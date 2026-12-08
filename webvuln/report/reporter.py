"""报告层实现：只读仓储汇总数据，输出 JSON / Markdown / HTML。

指标口径（全项目唯一一份，`/api/stats` 与报告都从这里取）：
- TP / FP / INCONCLUSIVE / PENDING 由平台自身结论算出，任何时刻都有值；
- FN / TN / PRECISION / RECALL 必须依赖真值集：有评测运行就填真实数字，
  没有就保持 `None` —— `None` 表示"未度量"，`0` 表示"度量过且为零"，两者不能混。

v1.0.0：SQL 全部移入 `infrastructure/repositories`，本层不再拼 SQL。
"""
from __future__ import annotations

import html
import json

from webvuln.contracts.report import Reporter
from webvuln.db.database import Database
from webvuln.infrastructure.repositories import ConclusionRepository, ScanRepository

NL = "\n"
UNMEASURED = "未度量（需真值集）"


class ReporterService(Reporter):
    def __init__(self, db: Database, evaluations=None):
        self.db = db
        self.scans = ScanRepository(db)
        self.conclusions = ConclusionRepository(db)
        self.evaluations = evaluations

    # ------------------------------------------------------------------ 单次扫描
    def summary(self, scan_id: str) -> dict:
        scan = self.scans.get_scan(scan_id)
        if scan is None:
            raise ValueError(f"扫描不存在: {scan_id}")
        target = self.scans.get_target_brief(scan["target_id"])
        findings = self.scans.findings(scan_id)

        state_counts: dict[str, int] = {}
        for row in findings:
            key = row["state"] or "PENDING"
            state_counts[key] = state_counts.get(key, 0) + 1

        metrics = {
            "TP": state_counts.get("CONFIRMED", 0),
            "FP": state_counts.get("REJECTED", 0),
            "INCONCLUSIVE": state_counts.get("INCONCLUSIVE", 0),
            "PENDING": state_counts.get("PENDING", 0),
            "FN": None,
            "TN": None,
            "PRECISION": None,
            "RECALL": None,
            "benchmark": None,
        }
        evaluation = self.evaluations.latest_run(scan_id) if self.evaluations else None
        if evaluation:
            measured = evaluation["metrics"]
            for key in ("FN", "TN", "PRECISION", "RECALL"):
                metrics[key] = measured.get(key)
            metrics["benchmark"] = evaluation["benchmark"]

        return {
            "scan": scan,
            "target": {"id": target["id"], "url": target["url"]} if target else None,
            "findings": findings,
            "metrics": metrics,
        }

    # ------------------------------------------------------------------ 全局指标
    def metrics_global(self) -> dict:
        counts = self.conclusions.state_counts()
        total_candidates = self.conclusions.count_candidates()
        decided = self.conclusions.count()
        metrics = {
            "TP": counts.get("CONFIRMED", 0),
            "FP": counts.get("REJECTED", 0),
            "INCONCLUSIVE": counts.get("INCONCLUSIVE", 0),
            "PENDING": max(total_candidates - decided, 0),
            "FN": None,
            "TN": None,
            "PRECISION": None,
            "RECALL": None,
            "by_vuln_type": self.conclusions.by_vuln_type(),
        }
        latest = self.evaluations.latest_run_global() if self.evaluations else None
        if latest:
            for key in ("FN", "TN", "PRECISION", "RECALL"):
                metrics[key] = latest["metrics"].get(key)
        return metrics

    # ---------------------------------------------------------------------- 渲染
    def render(self, scan_id: str, fmt: str) -> str:
        data = self.summary(scan_id)
        if fmt == "json":
            return json.dumps(data, ensure_ascii=False, indent=2)
        if fmt == "md":
            return self._to_md(data)
        if fmt == "html":
            return self._to_html(data)
        raise ValueError(f"不支持格式: {fmt}")

    @staticmethod
    def _metric_line(metrics: dict) -> str:
        fn = metrics["FN"] if metrics["FN"] is not None else UNMEASURED
        tn = metrics["TN"] if metrics["TN"] is not None else UNMEASURED
        precision = (f"{metrics['PRECISION']:.2%}" if metrics["PRECISION"] is not None
                     else UNMEASURED)
        recall = (f"{metrics['RECALL']:.2%}" if metrics["RECALL"] is not None
                  else UNMEASURED)
        benchmark = metrics.get("benchmark") or "-"
        return (
            f"TP={metrics['TP']} FP={metrics['FP']} FN={fn} TN={tn} "
            f"INCONCLUSIVE={metrics['INCONCLUSIVE']} "
            f"精确率={precision} 召回率={recall}（真值集：{benchmark}）"
        )

    @classmethod
    def _to_md(cls, data: dict) -> str:
        scan = data["scan"]
        lines = [
            f"# 扫描报告 {scan['id']}",
            f"- 目标: {data['target']['url'] if data['target'] else '?'}",
            f"- 开始: {scan['started_at']} 状态: {scan['status']}",
            f"- 指标: {cls._metric_line(data['metrics'])}",
            "",
            "| 候选 | 类型 | 参数 | 结论 | 证据等级 | 签署 |",
            "|---|---|---|---|---|---|",
        ]
        for row in data["findings"]:
            lines.append(
                f"| {row['id']} | {row['vuln_type']} | {row['parameter']} | "
                f"{row['state'] or 'PENDING'} | {row['evidence_level'] or '-'} | "
                f"{row['signed_by'] or '-'} |"
            )
        return NL.join(lines)

    @classmethod
    def _to_html(cls, data: dict) -> str:
        scan = data["scan"]
        rows = "".join(
            "<tr><td>{id}</td><td>{vt}</td><td>{p}</td><td>{s}</td><td>{e}</td><td>{sg}</td></tr>".format(
                id=html.escape(row["id"]), vt=row["vuln_type"],
                p=html.escape(row["parameter"]), s=row["state"] or "PENDING",
                e=row["evidence_level"] or "-",
                sg=html.escape(row["signed_by"] or "-"),
            )
            for row in data["findings"]
        )
        return (
            '<!doctype html><html lang="zh"><meta charset="utf-8">'
            f"<title>扫描报告 {scan['id']}</title>"
            f"<body><h1>扫描报告 {scan['id']}</h1>"
            f"<p>目标: {html.escape(data['target']['url'] if data['target'] else '?')}</p>"
            f"<p>指标: {html.escape(cls._metric_line(data['metrics']))}</p>"
            '<table border="1" cellspacing="0" cellpadding="4">'
            "<tr><th>候选</th><th>类型</th><th>参数</th><th>结论</th>"
            "<th>证据等级</th><th>签署</th></tr>"
            f"{rows}</table></body></html>"
        )
