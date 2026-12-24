"""持久化仓储：把 SQL 从应用层与展示层里彻底移出去。

分层约定（与 `docs/conventions/code-style.md` 一致）：
- 只有本模块与 `db/` 知道表结构；`application/`、`report/`、`web/` 一律不写 SQL；
- 一个仓储只对应一个聚合，跨聚合的查询放 `*_view` 方法并显式命名；
- 返回值统一为 dict 或域对象，不返回 sqlite3.Row（避免驱动类型泄漏到上层）。
"""
from __future__ import annotations

import json
from typing import Optional

from webvuln.db.database import Database
from webvuln.models.schemas import (
    AttackDecision, AttackResult, Conclusion, FindingCandidate, masked_result_payload,
    now_iso, severity_of, uid,
)

SCAN_RUNNING = "running"


class ScanRepository:
    """扫描聚合：scans / candidates / decisions / attack_runs。"""

    def __init__(self, db: Database):
        self.db = db

    # ---- scans ----
    def create_scan(self, scan_id: str, target_id: str, started_by: str,
                    parent_scan_id: str = "") -> None:
        self.db.execute(
            "INSERT INTO scans(id,target_id,status,started_by,started_at,parent_scan_id)"
            " VALUES(?,?,?,?,?,?)",
            (scan_id, target_id, SCAN_RUNNING, started_by, now_iso(), parent_scan_id or ""),
        )

    def child_scan(self, parent_scan_id: str) -> Optional[dict]:
        """该扫描直接续跑出的第一个子扫描（没有则 None）。"""
        return self.db.one(
            "SELECT * FROM scans WHERE parent_scan_id=? ORDER BY started_at, rowid LIMIT 1",
            (parent_scan_id,),
        )

    def leaf_scans_with_status(self, statuses: list[str]) -> list[dict]:
        """处于给定状态、且尚未被续跑（没有子扫描）的叶子扫描。

        已被续跑的父扫描不再出现在交接清单里：它的未竟工作由子扫描承接，
        否则每续跑一次都会重复列出整条扫描族。
        """
        if not statuses:
            return []
        marks = ",".join("?" for _ in statuses)
        rows = self.db.query(
            f"SELECT s.*, t.url AS target_url FROM scans s"
            f" LEFT JOIN targets t ON t.id=s.target_id"
            f" WHERE s.status IN ({marks})"
            f"   AND NOT EXISTS (SELECT 1 FROM scans c WHERE c.parent_scan_id=s.id)"
            f" ORDER BY s.started_at DESC",
            tuple(statuses),
        )
        return rows

    def leaf_scan_ids(self) -> list[str]:
        """尚未被续跑（没有子扫描）的扫描 id；父扫描的未竟工作由子扫描承接。"""
        return [r["id"] for r in self.db.query(
            "SELECT s.id FROM scans s WHERE NOT EXISTS"
            " (SELECT 1 FROM scans c WHERE c.parent_scan_id=s.id)"
        )]

    def scan_progress(self, scan_id: str) -> dict:
        """单次扫描的进度计数（候选/已结论/仍待审批）。"""
        row = self.db.one(
            "SELECT"
            " (SELECT COUNT(*) FROM candidates c WHERE c.scan_id=?) AS candidates,"
            " (SELECT COUNT(*) FROM candidates c JOIN conclusions con"
            "    ON con.candidate_id=c.id WHERE c.scan_id=?) AS concluded,"
            " (SELECT COUNT(*) FROM decisions d JOIN candidates c ON c.id=d.candidate_id"
            "    LEFT JOIN attack_runs r ON r.decision_id=d.id"
            "    LEFT JOIN conclusions con ON con.candidate_id=d.candidate_id"
            "    WHERE c.scan_id=? AND d.risk_level<>'low'"
            "      AND r.id IS NULL AND con.id IS NULL) AS pending",
            (scan_id, scan_id, scan_id),
        )
        return row or {"candidates": 0, "concluded": 0, "pending": 0}

    def decisions_with_status(self, scan_ids: Optional[list[str]] = None) -> list[dict]:
        """决策 + 候选签名 + 审批结果 + 是否已执行 + 结论状态（续跑与交接共用）。

        审批取该决策最新一条 `approvals(kind='attack')` 记录；`executed` 以
        `attack_runs` 是否存在为准——这才是"攻击是否真的发出过"的证据。
        """
        sql = (
            "SELECT d.id AS decision_id, d.id, d.candidate_id, d.function_name,"
            "       d.risk_level, d.reason, d.expected_result, d.decision_source,"
            "       d.cache_hit, d.created_at,"
            "       c.scan_id, c.target_id, c.vuln_type, c.endpoint, c.parameter,"
            "       t.url AS target_url,"
            "       (SELECT a.action FROM approvals a WHERE a.kind='attack' AND a.ref_id=d.id"
            "          ORDER BY a.created_at DESC, a.rowid DESC LIMIT 1) AS approval_action,"
            "       (SELECT a.actor FROM approvals a WHERE a.kind='attack' AND a.ref_id=d.id"
            "          ORDER BY a.created_at DESC, a.rowid DESC LIMIT 1) AS approved_by,"
            "       (SELECT a.reason FROM approvals a WHERE a.kind='attack' AND a.ref_id=d.id"
            "          ORDER BY a.created_at DESC, a.rowid DESC LIMIT 1) AS approval_reason,"
            "       (SELECT a.created_at FROM approvals a WHERE a.kind='attack' AND a.ref_id=d.id"
            "          ORDER BY a.created_at DESC, a.rowid DESC LIMIT 1) AS approved_at,"
            "       EXISTS(SELECT 1 FROM attack_runs r WHERE r.decision_id=d.id) AS executed,"
            "       (SELECT con.state FROM conclusions con"
            "          WHERE con.candidate_id=d.candidate_id LIMIT 1) AS conclusion_state"
            " FROM decisions d JOIN candidates c ON c.id=d.candidate_id"
            " LEFT JOIN targets t ON t.id=c.target_id"
        )
        params: tuple = ()
        if scan_ids is not None:
            if not scan_ids:
                return []
            marks = ",".join("?" for _ in scan_ids)
            sql += f" WHERE c.scan_id IN ({marks})"
            params = tuple(scan_ids)
        sql += " ORDER BY d.created_at, d.rowid"
        rows = self.db.query(sql, params)
        for row in rows:
            row["executed"] = bool(row.get("executed"))
        return rows

    def set_status(self, scan_id: str, status: str) -> None:
        self.db.execute(
            "UPDATE scans SET status=?, finished_at=? WHERE id=?",
            (status, now_iso(), scan_id),
        )

    def get_scan(self, scan_id: str) -> Optional[dict]:
        return self.db.one("SELECT * FROM scans WHERE id=?", (scan_id,))

    def latest_evidence_hash(self, scan_id: str) -> str:
        """该扫描最后一条证据的哈希（交接清单的证据锚点，空链返回空串）。"""
        row = self.db.one(
            "SELECT hash FROM evidence_index WHERE scan_id=?"
            " ORDER BY COALESCE(scan_seq,9223372036854775807),created_at,id DESC LIMIT 1",
            (scan_id,),
        )
        return (row or {}).get("hash") or ""

    def list_scans(self, limit: int = 50) -> list[dict]:
        return self.db.query(
            "SELECT * FROM scans ORDER BY started_at DESC LIMIT ?", (limit,)
        )

    def get_target_brief(self, target_id: str) -> Optional[dict]:
        """目标的最小展示信息（报告只需要 id 与 url，不暴露授权细节）。"""
        return self.db.one("SELECT id,url FROM targets WHERE id=?", (target_id,))

    def scan_id_of_candidate(self, candidate_id: str) -> str:
        row = self.db.one(
            "SELECT scan_id FROM candidates WHERE id=?", (candidate_id,)
        )
        if row is None:
            raise ValueError(f"候选不存在: {candidate_id}")
        return row["scan_id"]

    # ---- candidates ----
    def add_candidate(self, candidate: FindingCandidate) -> None:
        self.db.execute(
            "INSERT INTO candidates(id,scan_id,target_id,vuln_type,endpoint,parameter,"
            "claim,detector,created_at,endpoint_params,evidence_strength,"
            "matched_payload,object_ids)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (candidate.id, candidate.scan_id, candidate.target_id,
             candidate.vuln_type.value, candidate.endpoint, candidate.parameter,
             candidate.claim, candidate.detector, candidate.created_at,
             json.dumps(candidate.endpoint_params, ensure_ascii=False),
             candidate.evidence_strength.value,
             candidate.matched_payload or "",
             json.dumps(list(candidate.object_ids or []), ensure_ascii=False)),
        )

    def get_candidate(self, candidate_id: str) -> Optional[dict]:
        return _unwrap_candidate(
            self.db.one("SELECT * FROM candidates WHERE id=?", (candidate_id,))
        )

    def findings(self, scan_id: str) -> list[dict]:
        """候选 + 决策 + 结论 的宽表，供报告与前端复用同一口径。"""
        rows = self.db.query(
            "SELECT c.*, d.function_name, d.decision_source, d.risk_level,"
            "       con.id AS conclusion_id, con.state, con.evidence_level,"
            "       con.signed_by, con.signed_at"
            " FROM candidates c"
            " LEFT JOIN decisions d ON d.candidate_id=c.id"
            " LEFT JOIN conclusions con ON con.candidate_id=c.id"
            " WHERE c.scan_id=? ORDER BY c.created_at", (scan_id,),
        )
        return [_unwrap_candidate(row) for row in rows if row is not None]

    # ---- decisions ----
    def add_decision(self, decision: AttackDecision, risk_level: str) -> None:
        self.db.execute(
            "INSERT INTO decisions(id,candidate_id,function_name,reason,expected_result,"
            "decision_source,cache_hit,risk_level,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
            (decision.id, decision.candidate_id, decision.function_name,
             decision.reason, decision.expected_result, decision.decision_source,
             int(decision.cache_hit), risk_level, now_iso()),
        )

    def get_decision(self, decision_id: str) -> Optional[dict]:
        return self.db.one("SELECT * FROM decisions WHERE id=?", (decision_id,))

    def decision_executed(self, decision_id: str) -> bool:
        return self.db.one(
            "SELECT 1 AS x FROM attack_runs WHERE decision_id=?", (decision_id,)
        ) is not None

    def has_attack_evidence(self, candidate_id: str) -> bool:
        """该候选是否存在至少一条攻击执行证据（v1.1.11 / CR-01 签署门槛）。

        证据来源是 `attack_runs`：只有 AttackExecutor.execute() 真正调用了白名单
        攻击函数并拿到结果，编排层才会 add_attack_run；reject 决策、挂起、模型失败、
        人工否决都不会产生这一行。签署前用它确认"这条结论经过验证攻击"。
        """
        return self.db.one(
            "SELECT 1 AS x FROM attack_runs r JOIN decisions d ON d.id=r.decision_id"
            " WHERE d.candidate_id=? LIMIT 1", (candidate_id,)
        ) is not None

    def pending_decisions(self) -> list[dict]:
        """待人工审批的中高危决策：未执行、且该候选还没有结论。

        列名与 `/api/approvals/pending` 的响应保持一致（`decision_id`），
        这样路由层不需要再做字段映射，也不需要自己写 SQL。
        """
        return self.db.query(
            "SELECT d.id AS decision_id, d.id, d.risk_level, d.function_name,"
            "       d.reason, d.created_at,"
            "       c.id AS candidate_id, c.vuln_type, c.endpoint, c.parameter,"
            "       c.claim, c.scan_id, c.target_id, t.url AS target_url"
            " FROM decisions d"
            " JOIN candidates c ON c.id=d.candidate_id"
            " LEFT JOIN targets t ON t.id=c.target_id"
            " LEFT JOIN attack_runs r ON r.decision_id=d.id"
            " LEFT JOIN conclusions con ON con.candidate_id=d.candidate_id"
            " WHERE d.risk_level<>'low' AND r.id IS NULL AND con.id IS NULL"
            " ORDER BY d.created_at"
        )

    # ---- attack_runs ----
    def add_attack_run(self, decision_id: str, result: AttackResult) -> None:
        self.db.execute(
            "INSERT INTO attack_runs(id,decision_id,matched,result_json,executed_at)"
            " VALUES(?,?,?,?,?)",
            (uid("run"), decision_id, int(result.matched),
             json.dumps(masked_result_payload(result), ensure_ascii=False),
             result.executed_at),
        )


class BudgetStateRepository:
    """预算暂停/计数的持久化（v1.1.13）：墙钟时间落库，重启后可恢复并校准。

    只存原始字段，不解释业务语义（单调时钟换算在 `budget.BudgetGuard` 内完成）。
    """

    def __init__(self, db: Database):
        self.db = db

    def save(self, scan_id: str, state: dict) -> None:
        self.db.execute(
            "INSERT INTO budget_state(scan_id,target_url,started_wall,rounds,requests,"
            "paused_at_wall,paused_seconds,approval_wait_seconds)"
            " VALUES(?,?,?,?,?,?,?,?)"
            " ON CONFLICT(scan_id) DO UPDATE SET"
            " target_url=excluded.target_url, started_wall=excluded.started_wall,"
            " rounds=excluded.rounds, requests=excluded.requests,"
            " paused_at_wall=excluded.paused_at_wall,"
            " paused_seconds=excluded.paused_seconds,"
            " approval_wait_seconds=excluded.approval_wait_seconds",
            (
                scan_id, state.get("target_url", ""), float(state["started_wall"]),
                int(state.get("rounds", 0)), int(state.get("requests", 0)),
                state.get("paused_at_wall"),
                float(state.get("paused_seconds", 0.0)),
                float(state.get("approval_wait_seconds", 0.0)),
            ),
        )

    def load(self, scan_id: str) -> Optional[dict]:
        return self.db.one("SELECT * FROM budget_state WHERE scan_id=?", (scan_id,))


class ConclusionRepository:
    """结论聚合：conclusions（含签署字段）。"""

    def __init__(self, db: Database):
        self.db = db

    def add(self, conclusion: Conclusion, note: str = "") -> None:
        self.db.execute(
            "INSERT INTO conclusions(id,candidate_id,state,evidence_level,decided_by,"
            "signature_note,created_at) VALUES(?,?,?,?,?,?,?)",
            (conclusion.id, conclusion.candidate_id, conclusion.state.value,
             conclusion.evidence_level.value, conclusion.decided_by, note,
             conclusion.created_at),
        )

    def get(self, conclusion_id: str) -> Optional[dict]:
        return self.db.one("SELECT * FROM conclusions WHERE id=?", (conclusion_id,))

    def exists_for_candidate(self, candidate_id: str) -> bool:
        return self.db.one(
            "SELECT 1 AS x FROM conclusions WHERE candidate_id=?", (candidate_id,)
        ) is not None

    def sign(self, conclusion_id: str, *, actor: str, signed_at: str, note: str,
             signature: str, key_id: str, payload_hash: str) -> None:
        self.db.execute(
            "UPDATE conclusions SET signed_by=?, signed_at=?, signature_note=?,"
            " signature=?, signature_key_id=?, signed_payload_hash=? WHERE id=?",
            (actor, signed_at, note, signature, key_id, payload_hash, conclusion_id),
        )

    def list(self, scan_id: Optional[str] = None) -> list[dict]:
        """结论 + 候选字段的宽表；`scan_id` 为空时返回全部。

        `has_attack_evidence`（v1.1.11）：该候选是否执行过验证攻击（存在
        attack_runs 记录）。前端据此决定是否显示「签署」按钮；后端在
        ScanService.sign_conclusion 里仍会再校验一次（前端只是体验，不是门槛）。
        """
        sql = (
            "SELECT con.*, c.vuln_type, c.endpoint, c.parameter, c.scan_id,"
            "       c.detector, c.target_id, c.evidence_strength,"
            "       EXISTS(SELECT 1 FROM attack_runs ar"
            "              JOIN decisions d ON d.id=ar.decision_id"
            "              WHERE d.candidate_id=con.candidate_id) AS has_attack_evidence"
            " FROM conclusions con JOIN candidates c ON c.id=con.candidate_id"
        )
        if scan_id:
            rows = self.db.query(sql + " WHERE c.scan_id=? ORDER BY con.created_at",
                                 (scan_id,))
        else:
            rows = self.db.query(sql + " ORDER BY con.created_at")
        # 严重度是类型派生值（带证据强度修正），随行返回，前端不必再自己
        # 维护一份映射（D6）
        return [{**row,
                 "has_attack_evidence": bool(row.get("has_attack_evidence")),
                 "severity": severity_of(row["vuln_type"],
                                         row.get("evidence_strength")).value}
                for row in rows]

    def agent_reject_count(self, scan_id: Optional[str] = None) -> int:
        """agent_reject 计数（v1.1.11 / CR-01）：decided_by 以 `-reject` 结尾的
        结论数，即 Agent 决策"不验证"（未执行攻击）的候选。报告单列，不混进
        REJECTED/已排除。"""
        if scan_id:
            row = self.db.one(
                "SELECT COUNT(*) AS n FROM conclusions con"
                " JOIN candidates c ON c.id=con.candidate_id"
                " WHERE c.scan_id=? AND con.decided_by LIKE '%-reject'", (scan_id,),
            )
        else:
            row = self.db.one(
                "SELECT COUNT(*) AS n FROM conclusions WHERE decided_by LIKE '%-reject'"
            )
        return int(row["n"]) if row else 0

    def state_counts(self, scan_id: Optional[str] = None) -> dict[str, int]:
        if scan_id:
            rows = self.db.query(
                "SELECT con.state, COUNT(*) AS n FROM conclusions con"
                " JOIN candidates c ON c.id=con.candidate_id"
                " WHERE c.scan_id=? GROUP BY con.state", (scan_id,),
            )
        else:
            rows = self.db.query(
                "SELECT state, COUNT(*) AS n FROM conclusions GROUP BY state"
            )
        return {row["state"]: row["n"] for row in rows}

    def count(self) -> int:
        return self.db.one("SELECT COUNT(*) AS n FROM conclusions")["n"]

    def by_vuln_type(self) -> list[dict]:
        return self.db.query(
            "SELECT c.vuln_type, con.state, c.evidence_strength, COUNT(*) AS n"
            " FROM conclusions con"
            " JOIN candidates c ON c.id=con.candidate_id"
            " GROUP BY c.vuln_type, con.state, c.evidence_strength"
        )

    def by_severity(self) -> list[dict]:
        """按严重度聚合（D6）。严重度由 `类型 + 证据强度` 派生，在 Python 侧
        归并即可，不必为此在候选表里冗余一列——类型或强度变了，严重度自动跟着改。"""
        agg: dict[str, dict] = {}
        for row in self.by_vuln_type():
            sev = severity_of(row["vuln_type"],
                              row.get("evidence_strength")).value
            bucket = agg.setdefault(sev, {"severity": sev, "n": 0,
                                          "confirmed": 0, "suspected": 0})
            bucket["n"] += row["n"]
            if row["state"] == "CONFIRMED":
                bucket["confirmed"] += row["n"]
            elif row["state"] == "SUSPECTED":
                bucket["suspected"] += row["n"]
        order = ("critical", "high", "medium", "low")
        return sorted(agg.values(), key=lambda b: order.index(b["severity"])
                      if b["severity"] in order else len(order))

    def count_candidates(self) -> int:
        return self.db.one("SELECT COUNT(*) AS n FROM candidates")["n"]


class TruthRepository:
    """真值集：外部事实（靶场真实漏洞清单），只读为主。"""

    def __init__(self, db: Database):
        self.db = db

    def replace_all(self, benchmark: str, entries: list[dict]) -> int:
        """整批替换某 benchmark 的真值表，避免重复加载产生脏数据。"""
        self.db.execute("DELETE FROM truth_entries WHERE benchmark=?", (benchmark,))
        count = 0
        for entry in entries:
            self.db.execute(
                "INSERT INTO truth_entries(id,benchmark,vuln_type,endpoint,parameter,"
                "is_vulnerable,notes) VALUES(?,?,?,?,?,?,?)",
                (
                    entry.get("id") or f"truth-{benchmark}-{count}-{uid('t')}",
                    benchmark,
                    entry["vuln_type"],
                    entry.get("endpoint", ""),
                    entry.get("parameter", ""),
                    1 if entry.get("is_vulnerable") else 0,
                    entry.get("notes", ""),
                ),
            )
            count += 1
        return count

    def list(self, benchmark: str) -> list[dict]:
        return self.db.query(
            "SELECT * FROM truth_entries WHERE benchmark=? ORDER BY vuln_type,endpoint,parameter",
            (benchmark,),
        )

    def benchmarks(self) -> list[str]:
        return [row["benchmark"] for row in self.db.query(
            "SELECT DISTINCT benchmark FROM truth_entries ORDER BY benchmark"
        )]


class EvaluationRunRepository:
    """评测运行记录：每次评测的指标快照，供报告与全局指标回溯。"""

    def __init__(self, db: Database):
        self.db = db

    def add(self, run_id: str, scan_id: str, benchmark: str, metrics: dict) -> None:
        self.db.execute(
            "INSERT INTO evaluation_runs(id,scan_id,benchmark,metrics_json,created_at)"
            " VALUES(?,?,?,?,?)",
            (run_id, scan_id, benchmark,
             json.dumps(metrics, ensure_ascii=False), now_iso()),
        )

    def latest_for_scan(self, scan_id: str) -> Optional[dict]:
        row = self.db.one(
            "SELECT * FROM evaluation_runs WHERE scan_id=? ORDER BY created_at DESC,id DESC LIMIT 1",
            (scan_id,),
        )
        return _unwrap_run(row) if row else None

    def latest_global(self) -> Optional[dict]:
        row = self.db.one(
            "SELECT * FROM evaluation_runs ORDER BY created_at DESC,id DESC LIMIT 1"
        )
        return _unwrap_run(row) if row else None


def _unwrap_run(row: dict) -> dict:
    """评测结果整体入库（含 missed/unmatched 明细），但对外统一暴露 metrics。

    入库的是完整结果（便于回溯"当时漏了哪条"），读出来时必须把
    `metrics` 提一层，否则调用方拿到的是外层字典，`.get("FN")` 永远是 None。
    """
    payload = json.loads(row["metrics_json"])
    metrics = payload.get("metrics", payload)
    return {**row, "metrics": metrics, "detail": payload}


def _unwrap_candidate(row: Optional[dict]) -> Optional[dict]:
    """把候选行的 JSON 列解析成对象。

    `endpoint_params` 在库里是 TEXT（SQLite 没有 JSON 类型），上层若拿到字符串
    会静默退化成"空参数"——攻击就打到站点首页了，正是 D1 的症状。在仓储边界
    统一解析，避免每个调用方各写一遍 json.loads。
    """
    if row is None:
        return None
    out = dict(row)
    raw = out.get("endpoint_params")
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except (TypeError, ValueError):
            parsed = {}
        out["endpoint_params"] = parsed if isinstance(parsed, dict) else {}
    elif raw is None:
        out["endpoint_params"] = {}
    # v1.1.10：IDOR 观察到的对象编号（JSON 列表）同样在仓储边界解析。
    raw_ids = out.get("object_ids")
    if isinstance(raw_ids, str):
        try:
            parsed_ids = json.loads(raw_ids)
        except (TypeError, ValueError):
            parsed_ids = []
        out["object_ids"] = ([str(x) for x in parsed_ids]
                             if isinstance(parsed_ids, list) else [])
    elif raw_ids is None:
        out["object_ids"] = []
    if out.get("matched_payload") is None:
        out["matched_payload"] = ""
    return out
