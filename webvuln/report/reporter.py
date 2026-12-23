"""报告层实现：只读仓储汇总数据，输出 JSON / Markdown / HTML。

指標口径（全项目唯一一份，`/api/stats` 与报告都从这里取）：

- **结论分布**（任何时刻都有值）：`CONFIRMED`（已确认）/ `SUSPECTED`（疑似）/
  `INCONCLUSIVE`（证据不足）/ `PENDING`（待定）/ `REJECTED`（已排除）。
- **TP / FP / FN / TN / PRECISION / RECALL** 只能由**真值集评测**得出：
  有评测运行就填真实数字，没有一律 `None`。

为什么不再用"TP=已确认、FP=已排除"（D4）：全项目没有任何代码会把结论置为
"已排除"（验证未复现一律记"证据不足"），所以这样算出来的 FP 恒为 0、TP 恒
等于"我们自己说已确认的数量"——这是自证，不是度量。误报会被直接显示成 TP。

v1.0.0：SQL 全部移入 `infrastructure/repositories`，本层不再拼 SQL。
"""
from __future__ import annotations

import html
import json

from webvuln.contracts.report import Reporter
from webvuln.db.database import Database
from webvuln.infrastructure.repositories import ConclusionRepository, ScanRepository
from webvuln.models.schemas import external_status_of, severity_of

NL = "\n"
UNMEASURED = "未度量（需真值集）"

# 评测才有的指标：没有评测运行时必须全部为 None（`0` 与 `未度量` 不能混）。
# v1.1.5：补 F1 / Specificity / 完成率 / 未完成计数 / Wilson 区间 / 外部状态分布。
# v1.1.6：补覆盖度（范围开关之外的样本单列，避免召回率被静默稀释）。
MEASURED_METRICS = (
    "TP", "FP", "FN", "TN", "PRECISION", "RECALL",
    "F1", "SPECIFICITY", "COMPLETION", "INCOMPLETE",
    "INCONCLUSIVE_SAMPLES", "INCONCLUSIVE_RATE", "INCOMPLETE_RATE",
    "EXTERNAL_STATUS_COUNTS", "COVERAGE",
    "PRECISION_CI", "RECALL_CI", "SPECIFICITY_CI", "COMPLETION_CI",
)


def _distribution(counts: dict[str, int], pending: int) -> dict:
    """结论分布。旧库可能没有 REJECTED 行，取 0 而不是缺键。"""
    return {
        "CONFIRMED": counts.get("CONFIRMED", 0),
        "SUSPECTED": counts.get("SUSPECTED", 0),
        "INCONCLUSIVE": counts.get("INCONCLUSIVE", 0),
        "REJECTED": counts.get("REJECTED", 0),
        "PENDING": max(int(pending), 0),
    }


def _unmeasured() -> dict:
    return {key: None for key in MEASURED_METRICS}


def severity_distribution(findings: list[dict]) -> dict[str, int]:
    """按严重度统计候选数（D6 的环形图数据源）。

    严重度由漏洞类型（以及证据强度）决定（`schemas.severity_of`），与结论状态解耦：
    一个"证据不足"的 SQLi 仍然是有可能很严重的洞，不能因为没验成就当低危。
    反过来，只确认到"端点会反序列化攻击者字节"的反序列化按 high 计，因为
    按类型给 critical 等于用漏洞类型的上限冒充本次结论的证据。
    """
    dist = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for row in findings:
        dist[severity_of(row.get("vuln_type"),
                         row.get("evidence_strength")).value] += 1
    return dist


class ReporterService(Reporter):
    def __init__(self, db: Database, evaluations=None,
                 vuln_scope: list[str] | None = None):
        self.db = db
        self.scans = ScanRepository(db)
        self.conclusions = ConclusionRepository(db)
        self.evaluations = evaluations
        self.vuln_scope = list(vuln_scope or [])

    # ------------------------------------------------------------------ 单次扫描
    def summary(self, scan_id: str) -> dict:
        scan = self.scans.get_scan(scan_id)
        if scan is None:
            raise ValueError(f"扫描不存在: {scan_id}")
        target = self.scans.get_target_brief(scan["target_id"])
        findings = self.scans.findings(scan_id)
        # 严重度在这里补进每条 finding：前端表格要按严重度筛选/排序，
        # 由后端统一算一次，避免前端另存一份类型→严重度的表（D6）。
        for row in findings:
            row["severity"] = severity_of(row.get("vuln_type"),
                                          row.get("evidence_strength")).value
            # v1.1.5：结论导出统一附对外四态（未产生结论的中间态 → INCOMPLETE）
            row["external_status"] = external_status_of(
                row.get("state"), row.get("evidence_strength")).value

        state_counts: dict[str, int] = {}
        for row in findings:
            key = row["state"] or "PENDING"
            state_counts[key] = state_counts.get(key, 0) + 1

        pending = state_counts.get("PENDING", 0)
        metrics = {
            **_unmeasured(),
            **_distribution(state_counts, pending),
            # v1.1.11（CR-01）：Agent 决策"不验证"的计数单列。这类结论落
            # INCONCLUSIVE（证据不足），不混进 REJECTED（已排除）。
            "agent_reject": self.conclusions.agent_reject_count(scan_id),
            "by_severity": severity_distribution(findings),
            "benchmark": None,
        }
        evaluation = self.evaluations.latest_run(scan_id) if self.evaluations else None
        if evaluation:
            measured = evaluation["metrics"]
            for key in MEASURED_METRICS:
                metrics[key] = measured.get(key)
            metrics["benchmark"] = evaluation["benchmark"]

        return {
            "scan": scan,
            "target": {"id": target["id"], "url": target["url"]} if target else None,
            "vuln_scope": list(self.vuln_scope),
            "findings": findings,
            "metrics": metrics,
        }

    # ------------------------------------------------------------------ 全局指标
    def metrics_global(self) -> dict:
        counts = self.conclusions.state_counts()
        total_candidates = self.conclusions.count_candidates()
        decided = self.conclusions.count()
        metrics = {
            **_unmeasured(),
            **_distribution(counts, max(total_candidates - decided, 0)),
            "agent_reject": self.conclusions.agent_reject_count(),
            "by_vuln_type": self.conclusions.by_vuln_type(),
            "by_severity": self.conclusions.by_severity(),
            "benchmark": None,
        }
        latest = self.evaluations.latest_run_global() if self.evaluations else None
        if latest:
            for key in MEASURED_METRICS:
                metrics[key] = latest["metrics"].get(key)
            metrics["benchmark"] = latest.get("benchmark")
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
        """一行指标。TP/FP 与 FN/TN 同口径：没有真值集就不给数字。

        v1.1.0 之前这里写死了 `TP={metrics['TP']}`，等于把"我们自己确认了
        几条"当成"检出率"（D4）。现在 TP/FP 也只在评测后才有值。
        """
        def measured(key: str, *, pct: bool = False) -> str:
            value = metrics.get(key)
            if value is None:
                return UNMEASURED
            return f"{value:.2%}" if pct else str(value)

        distribution = (
            f"已确认={metrics.get('CONFIRMED', 0)} "
            f"疑似={metrics.get('SUSPECTED', 0)} "
            f"证据不足={metrics.get('INCONCLUSIVE', 0)} "
            f"待定={metrics.get('PENDING', 0)} "
            f"不验证(agent_reject)={metrics.get('agent_reject', 0)}"
        )
        benchmark = metrics.get("benchmark") or "-"
        ci = metrics.get("RECALL_CI")
        recall_ci = (f" [{ci['lower']:.2%}, {ci['upper']:.2%}]"
                     if isinstance(ci, dict) else "")
        coverage = metrics.get("COVERAGE")
        coverage_txt = (
            f" 范围外={coverage['out_of_scope']}"
            if isinstance(coverage, dict) and coverage.get("out_of_scope") else ""
        )
        return (
            f"{distribution} | TP={measured('TP')} FP={measured('FP')} "
            f"FN={measured('FN')} TN={measured('TN')} "
            f"精确率={measured('PRECISION', pct=True)} "
            f"召回率={measured('RECALL', pct=True)}{recall_ci} "
            f"F1={measured('F1', pct=True)} "
            f"特异度={measured('SPECIFICITY', pct=True)} "
            f"完成率={measured('COMPLETION', pct=True)} "
            f"未完成={measured('INCOMPLETE')}{coverage_txt}（真值集：{benchmark}）"
        )

    @classmethod
    def _to_md(cls, data: dict) -> str:
        scan = data["scan"]
        scope = ",".join(data.get("vuln_scope") or []) or "全量"
        lines = [
            f"# 扫描报告 {scan['id']}",
            f"- 目标: {data['target']['url'] if data['target'] else '?'}",
            f"- 开始: {scan['started_at']} 状态: {scan['status']}",
            f"- 生效范围: {scope}",
            f"- 指标: {cls._metric_line(data['metrics'])}",
            "",
            "| 候选 | 类型 | 严重度 | 参数 | 结论 | 对外状态 | 证据等级 | 签署 |",
            "|---|---|---|---|---|---|---|---|",
        ]
        for row in data["findings"]:
            lines.append(
                f"| {row['id']} | {row['vuln_type']} | "
                f"{severity_of(row.get('vuln_type'), row.get('evidence_strength')).value} | "
                f"{row['parameter']} | {row['state'] or 'PENDING'} | "
                f"{row.get('external_status') or '-'} | "
                f"{row['evidence_level'] or '-'} | {row['signed_by'] or '-'} |"
            )
        return NL.join(lines)

    @classmethod
    def _to_html(cls, data: dict) -> str:
        scan = data["scan"]
        rows = "".join(
            "<tr><td>{id}</td><td>{vt}</td><td>{sv}</td><td>{p}</td>"
            "<td>{s}</td><td>{es}</td><td>{e}</td><td>{sg}</td></tr>".format(
                id=html.escape(row["id"]), vt=row["vuln_type"],
                sv=severity_of(row.get("vuln_type"),
                               row.get("evidence_strength")).value,
                p=html.escape(row["parameter"]), s=row["state"] or "PENDING",
                es=html.escape(row.get("external_status") or "-"),
                e=row["evidence_level"] or "-",
                sg=html.escape(row["signed_by"] or "-"),
            )
            for row in data["findings"]
        )
        scope = html.escape(",".join(data.get("vuln_scope") or []) or "全量")
        return (
            '<!doctype html><html lang="zh"><meta charset="utf-8">'
            f"<title>扫描报告 {scan['id']}</title>"
            f"<body><h1>扫描报告 {scan['id']}</h1>"
            f"<p>目标: {html.escape(data['target']['url'] if data['target'] else '?')}</p>"
            f"<p>生效范围: {scope}</p>"
            f"<p>指标: {html.escape(cls._metric_line(data['metrics']))}</p>"
            '<table border="1" cellspacing="0" cellpadding="4">'
            "<tr><th>候选</th><th>类型</th><th>严重度</th><th>参数</th>"
            "<th>结论</th><th>对外状态</th><th>证据等级</th><th>签署</th></tr>"
            f"{rows}</table></body></html>"
        )
