"""真值集评测用例：把"平台自己算出来的数"和"外部事实"对齐。

为什么必须独立成一个模块：TP/FP/FN/TN **全都**要外部真值才能成立。
"平台确认了几条"不等于 TP——那只是平台自己的结论数量，误报也会被算进去。
没有外部真值就一个数字都不该给：未度量用 `None`（code-style 第 5 节）。

匹配规则（保守、可解释）：
- 漏洞类型必须一致；
- 真值条目的 `endpoint` 非空时，按"候选 endpoint 包含该片段"匹配
  （检测器给出的是完整 URL，真值表写路径片段更稳定）；
- 真值条目的 `parameter` 非空时必须与候选参数完全一致。

指标口径（v3.0 §7.1 / 第二轮回执 2.3、2.5）：
- 每个真值条目先映射到对外四态（CONFIRMED / NOT_CONFIRMED / INCONCLUSIVE /
  INCOMPLETE，见 `models.schemas.external_status_of`）；
- TP = 阳性样本且 CONFIRMED；FP = 阴性样本且 CONFIRMED；
- FN = 阳性样本且非 CONFIRMED（未确认 / 证据不足 / 未完成）；
- TN = 阴性样本且非 CONFIRMED；
- 另报 F1、Specificity、完成率（未完成不计完成；证据不足算完成）、
  外部状态计数与比例、Wilson 95% 置信区间、按漏洞类别分组；
- 逐样本结果 `per_sample` 随评测结果导出，供统一脚本复算。
"""
from __future__ import annotations

import json
from collections import Counter
from typing import Optional

from webvuln.application.statistics import (
    aggregate_external_status,
    mcnemar_from_pairs,
    wilson_interval,
)
from webvuln.infrastructure.repositories import (
    ConclusionRepository, EvaluationRunRepository, ScanRepository, TruthRepository,
)
from webvuln.models.schemas import (
    CandidateState, ExternalStatus, external_status_of, now_iso, uid,
)

_INCOMPLETE_SCAN_STATUSES = ("stopped_budget", "failed", "incomplete")


class EvaluationError(ValueError):
    pass


class EvaluationService:
    def __init__(
        self,
        scans: ScanRepository,
        conclusions: ConclusionRepository,
        truth: TruthRepository,
        runs: EvaluationRunRepository,
        vuln_scope: Optional[list[str]] = None,
    ):
        self.scans = scans
        self.conclusions = conclusions
        self.truth = truth
        self.runs = runs
        # v1.1.6：生效的检测范围（空 = 全量）。只用于给逐样本打 `in_scope`
        # 标记与单列覆盖度，**不改变**混淆矩阵口径——范围开关放开的只是
        # "检测哪些类型"，不是"哪些真值样本可以不判"。
        self.vuln_scope = list(vuln_scope or [])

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
        scan = self.scans.get_scan(scan_id)
        if scan is None:
            raise EvaluationError(f"扫描不存在: {scan_id}")
        benchmark = benchmark or self._default_benchmark()
        truth_rows = self.truth.list(benchmark)
        if not truth_rows:
            raise EvaluationError(
                f"真值集为空（benchmark={benchmark}）：请先 truth-load 导入真值表"
            )

        rows = self.conclusions.list(scan_id)
        confirmed = [r for r in rows if r["state"] == CandidateState.CONFIRMED.value]
        scan_status = scan.get("status") or ""
        scan_incomplete = scan_status in _INCOMPLETE_SCAN_STATUSES

        matched_confirmed_ids: set[str] = set()
        missed: list[dict] = []
        per_sample: list[dict] = []

        for entry in truth_rows:
            matched_rows = [r for r in rows if _matches(entry, r)]
            external = _sample_external_status(matched_rows, scan_incomplete)
            in_scope = (not self.vuln_scope
                        or str(entry["vuln_type"]) in self.vuln_scope)
            if entry["is_vulnerable"] and external == ExternalStatus.CONFIRMED.value:
                matched_confirmed_ids.update(r["id"] for r in matched_rows)
            per_sample.append({
                "sample_id": entry["id"],
                "vuln_type": entry["vuln_type"],
                "endpoint": entry.get("endpoint", ""),
                "parameter": entry.get("parameter", ""),
                "is_vulnerable": bool(entry["is_vulnerable"]),
                "in_scope": in_scope,
                "external_status": external,
                "internal_states": sorted({r["state"] for r in matched_rows}),
                "conclusion_ids": [r["id"] for r in matched_rows],
            })
            if entry["is_vulnerable"] and external != ExternalStatus.CONFIRMED.value:
                missed.append(_brief(entry, external))

        unmatched_confirmed = [c for c in confirmed if c["id"] not in matched_confirmed_ids]
        truth_safe = [t for t in truth_rows if not t["is_vulnerable"]]
        true_negatives = [
            _brief(entry, external) for entry, external in (
                (t, next(s["external_status"] for s in per_sample
                         if s["sample_id"] == t["id"]))
                for t in truth_safe
            ) if external != ExternalStatus.CONFIRMED.value
        ]

        # v3.0 §7.1 混淆矩阵（逐样本外部状态口径）
        tp = sum(1 for s in per_sample
                 if s["is_vulnerable"] and s["external_status"] == "CONFIRMED")
        fn = sum(1 for s in per_sample
                 if s["is_vulnerable"] and s["external_status"] != "CONFIRMED")
        fp = sum(1 for s in per_sample
                 if not s["is_vulnerable"] and s["external_status"] == "CONFIRMED")
        tn = sum(1 for s in per_sample
                 if not s["is_vulnerable"] and s["external_status"] != "CONFIRMED")

        metrics = {
            "TP": tp,
            "FP": fp,
            "FN": fn,
            "TN": tn,
            # 结论分布一并给出（行级，保留旧字段语义）：FP 是"确认了但真值里没有"，
            # 单列疑似/证据不足才能解释"为什么某条真值没算 TP"（D3/D4）。
            "CONFIRMED": len(confirmed),
            "SUSPECTED": sum(
                1 for r in rows if r["state"] == CandidateState.SUSPECTED.value
            ),
            "INCONCLUSIVE": sum(
                1 for r in rows if r["state"] == CandidateState.INCONCLUSIVE.value
            ),
            "truth_total": len(truth_rows),
            "truth_vulnerable": sum(1 for t in truth_rows if t["is_vulnerable"]),
        }
        metrics.update(_sample_metrics(per_sample))
        metrics["by_category"] = _by_category(per_sample)
        # v1.1.6：覆盖度单列。范围开关之外的样本仍按 §7.1 计入 FN/TN（口径
        # 不变），但必须能一眼看出"这几条根本没在范围内检测过"，否则召回率
        # 被稀释了还查不出原因。同时给一份只看范围内的同套指标供交叉核对。
        in_scope_samples = [s for s in per_sample if s.get("in_scope", True)]
        out_scope_samples = [s for s in per_sample if not s.get("in_scope", True)]
        metrics["COVERAGE"] = {
            "vuln_scope": list(self.vuln_scope) or "全量",
            "in_scope": len(in_scope_samples),
            "out_of_scope": len(out_scope_samples),
            "out_of_scope_samples": [s["sample_id"] for s in out_scope_samples],
        }
        metrics["IN_SCOPE_METRICS"] = _sample_metrics(in_scope_samples)

        run_id = uid("eval")
        result = {
            "run_id": run_id,
            "scan_id": scan_id,
            "benchmark": benchmark,
            "scan_status": scan_status,
            "metrics": metrics,
            "per_sample": per_sample,
            "unmatched_confirmed": [_brief(c) for c in unmatched_confirmed],
            "missed": missed,
            "created_at": now_iso(),
        }
        self.runs.add(run_id, scan_id, benchmark, result)
        return result

    # ------------------------------------------------------- 配对比较 / 重复聚合
    def compare(self, scan_a: str, scan_b: str,
                benchmark: Optional[str] = None) -> dict:
        """两组在同一批样本上的配对比较：McNemar 精确检验（v3.0 §8.1）。"""
        benchmark = benchmark or self._default_benchmark()
        eval_a = self.evaluate(scan_a, benchmark)
        eval_b = self.evaluate(scan_b, benchmark)
        a_map = {s["sample_id"]: s for s in eval_a["per_sample"]}
        b_map = {s["sample_id"]: s for s in eval_b["per_sample"]}
        sample_ids = [sid for sid in a_map if sid in b_map]
        flags_a = [a_map[sid]["external_status"] == "CONFIRMED" for sid in sample_ids]
        flags_b = [b_map[sid]["external_status"] == "CONFIRMED" for sid in sample_ids]
        test = mcnemar_from_pairs(flags_a, flags_b)
        return {
            "benchmark": benchmark,
            "scan_a": scan_a,
            "scan_b": scan_b,
            "paired_samples": len(sample_ids),
            **test,
            "per_sample": [
                {
                    "sample_id": sid,
                    "a_status": a_map[sid]["external_status"],
                    "b_status": b_map[sid]["external_status"],
                }
                for sid in sample_ids
            ],
        }

    def evaluate_repeats(self, scan_ids: list[str],
                         benchmark: Optional[str] = None) -> dict:
        """三次重复的聚合：逐样本取众数（平票保守），另报每轮指标供算波动。"""
        if not scan_ids:
            raise EvaluationError("至少需要一次扫描")
        benchmark = benchmark or self._default_benchmark()
        evaluations = [self.evaluate(sid, benchmark) for sid in scan_ids]
        by_run = [{s["sample_id"]: s for s in ev["per_sample"]}
                  for ev in evaluations]
        base = evaluations[0]["per_sample"]
        aggregated: list[dict] = []
        for sample in base:
            sid = sample["sample_id"]
            statuses = [run[sid]["external_status"] for run in by_run if sid in run]
            aggregated.append({
                **{k: sample[k] for k in (
                    "sample_id", "vuln_type", "endpoint", "parameter",
                    "is_vulnerable",
                )},
                "external_status": aggregate_external_status(statuses),
                "run_statuses": statuses,
            })
        metrics = _sample_metrics(aggregated)
        metrics["by_category"] = _by_category(aggregated)
        return {
            "benchmark": benchmark,
            "scan_ids": list(scan_ids),
            "runs": len(scan_ids),
            "metrics": metrics,
            "per_sample": aggregated,
            "per_run": [
                {"scan_id": ev["scan_id"], "metrics": ev["metrics"]}
                for ev in evaluations
            ],
        }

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


def _sample_external_status(matched_rows: list[dict], scan_incomplete: bool) -> str:
    """把同一真值条目命中的多条结论归并成样本级对外状态。

    优先级：CONFIRMED > INCONCLUSIVE > INCOMPLETE > NOT_CONFIRMED；
    无任何结论时，扫描因预算/故障中断 → INCOMPLETE，否则 NOT_CONFIRMED
    （无候选/流程走完但未达确认标准）。
    """
    mapped = [
        external_status_of(r["state"], r.get("evidence_strength")).value
        for r in matched_rows
    ]
    if "CONFIRMED" in mapped:
        return "CONFIRMED"
    if "INCONCLUSIVE" in mapped:
        return "INCONCLUSIVE"
    if "INCOMPLETE" in mapped:
        return "INCOMPLETE"
    if matched_rows:
        # 只剩 REJECTED（检查充分且未达确认标准）
        return "NOT_CONFIRMED"
    return "INCOMPLETE" if scan_incomplete else "NOT_CONFIRMED"


def _sample_metrics(samples: list[dict]) -> dict:
    """由逐样本外部状态计算混淆矩阵、派生指标、计数与 Wilson 95% CI。"""
    total = len(samples)
    tp = sum(1 for s in samples
             if s["is_vulnerable"] and s["external_status"] == "CONFIRMED")
    fn = sum(1 for s in samples
             if s["is_vulnerable"] and s["external_status"] != "CONFIRMED")
    fp = sum(1 for s in samples
             if not s["is_vulnerable"] and s["external_status"] == "CONFIRMED")
    tn = sum(1 for s in samples
             if not s["is_vulnerable"] and s["external_status"] != "CONFIRMED")
    counts = Counter(s["external_status"] for s in samples)
    incomplete = counts.get("INCOMPLETE", 0)
    inconclusive = counts.get("INCONCLUSIVE", 0)
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    specificity = _ratio(tn, tn + fp)
    f1 = _ratio(2 * tp, 2 * tp + fp + fn)
    completion = _ratio(total - incomplete, total)
    return {
        "TP": tp,
        "FP": fp,
        "FN": fn,
        "TN": tn,
        "PRECISION": precision,
        "RECALL": recall,
        "F1": f1,
        "SPECIFICITY": specificity,
        "COMPLETION": completion,
        "INCOMPLETE": incomplete,
        "INCONCLUSIVE_SAMPLES": inconclusive,
        "NOT_CONFIRMED_SAMPLES": counts.get("NOT_CONFIRMED", 0),
        "CONFIRMED_SAMPLES": counts.get("CONFIRMED", 0),
        "EXTERNAL_STATUS_COUNTS": {
            "CONFIRMED": counts.get("CONFIRMED", 0),
            "NOT_CONFIRMED": counts.get("NOT_CONFIRMED", 0),
            "INCONCLUSIVE": inconclusive,
            "INCOMPLETE": incomplete,
        },
        "INCONCLUSIVE_RATE": _ratio(inconclusive, total),
        "INCOMPLETE_RATE": _ratio(incomplete, total),
        "PRECISION_CI": wilson_interval(tp, tp + fp),
        "RECALL_CI": wilson_interval(tp, tp + fn),
        "SPECIFICITY_CI": wilson_interval(tn, tn + fp),
        "COMPLETION_CI": wilson_interval(total - incomplete, total),
    }


def _by_category(samples: list[dict]) -> dict:
    """按漏洞类别分别展示（v3.0 §8.1；分类结果只做描述）。"""
    groups: dict[str, list[dict]] = {}
    for sample in samples:
        groups.setdefault(sample["vuln_type"], []).append(sample)
    return {
        vuln_type: {
            "samples": len(rows),
            **_sample_metrics(rows),
        }
        for vuln_type, rows in sorted(groups.items())
    }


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


def _brief(row: dict, external_status: Optional[str] = None) -> dict:
    out = {
        "vuln_type": row.get("vuln_type"),
        "endpoint": row.get("endpoint"),
        "parameter": row.get("parameter"),
        "state": row.get("state"),
    }
    if external_status is not None:
        out["external_status"] = external_status
    return out
