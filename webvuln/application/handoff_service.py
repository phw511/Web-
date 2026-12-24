"""跨轮交接用例：把"审批人离线时堆积的未决工作"固化为可续跑的证据链快照。

背景：提交人可以先上传目标/批次并发起扫描，但中高危攻击与目标注册必须由
在线的 approver/signer 人工批准（global.md §2「人不缺席」）。上一轮 AI Agent
遇到审批人离线时若只把待办留在内存或聊天记录里，下一轮 Agent 就无法从系统
证据链接续。本服务把堆积项写成 chain.jsonl 中 kind=`handoff` 的结构化记录：

- 每条待办带 decision_id / target_id / scan_id / 所需角色 / 该扫描的证据锚点；
- 快照附 `chain_head_hash`、`evidence_verified`、`handoff_digest`，下一轮可校验
  上轮证据链未被篡改，也能按 digest 判断是否产生了新的堆积；
- `resume_policy` 明确禁止 AI Agent 代行审批：本服务只读待办 + 追加证据，
  绝不调用 approve/reject，也不发起任何攻击请求。

v1.1.13 起快照覆盖四类未完成工作（对应 `pending_count` 的四个分项）：

| 列表 | 含义 | 下一步动作（结构化 `next_action`） |
|---|---|---|
| `pending_targets` | 待审批目标/批次 | `decide_target`（approver） |
| `pending_decisions` | 待审批中高危攻击决策 | `decide_attack`（approver/signer） |
| `interrupted_scans` | 未续跑过的中断扫描（stopped_budget / incomplete / failed） | `resume_scan`（submitter，新建子扫描） |
| `approved_unexecuted` | 已批准但无攻击执行记录（attack_runs）的决策 | `resume_scan`（沿用已批准决策） |

`handoff` 记录使用保留 scan_id（`handoff-backlog`），不混入单次扫描的子链，
因此既有 `verify_scan(scan_id)` 与报告口径不受影响；全链 `verify()` 与锚点
仍覆盖这些记录，改一条即被发现。
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Optional

from webvuln.contracts.authz import Authorizer
from webvuln.contracts.evidence import EvidenceStore
from webvuln.infrastructure.repositories import ScanRepository
from webvuln.models.schemas import TargetStatus, now_iso

HANDOFF_SCAN_ID = "handoff-backlog"

# 中断扫描：扫描没走完，但原因不是"等审批"而是预算/模型/异常。
# 扫描仍可续跑：由 `resume_scan` 新建子扫描承接未竟工作（旧扫描与证据不变）。
INTERRUPTED_STATUSES = ("stopped_budget", "incomplete", "failed")

RESUME_POLICY = {
    "mode": "handoff_only",
    "allowed_next_round_actions": [
        "读取本清单与链内 kind=handoff 记录，核对 chain_head_hash、evidence_verified 与 handoff_digest",
        "依据证据锚点回放上轮扫描，整理待审批包交由在线 approver/signer 处理",
        "对已获批的目标或已审批的决策继续完成扫描、执行与签署等未竟工作",
        "对 interrupted_scans 中的中断扫描调用 resume_scan（POST /api/scans/{scan_id}/resume "
        "或 CLI resume）：新建 scan_id 并通过 parent_scan_id 关联原扫描，旧扫描与证据保持不可变；"
        "沿用已批准目标与已批准决策，已执行过的攻击不重复发送，剩余候选继续",
        "对 approved_unexecuted 中的决策同样调用 resume_scan：继承原审批人与理由执行，不重新审批",
    ],
    "forbidden_actions": [
        "AI Agent 不得代替 approver/signer 批准或否决目标、批次与中高危攻击决策",
        "未获人工批准前不得对目标发起任何中高危攻击请求",
        "不得对同一扫描族重复发送已有攻击执行记录（attack_runs）的同一候选签名的验证攻击",
        "不得原地改写或向被续跑的旧扫描追加证据（续跑必须新建子扫描）",
    ],
    "required_roles": {
        "target": "approver",
        "medium": "approver",
        "high": "signer",
        "interrupted_scan": "submitter",
        "approved_unexecuted": "submitter",
    },
    "next_action_fields": ["action", "role", "http", "cli", "web"],
}


def _target_action(target_id: str) -> dict:
    return {
        "action": "decide_target",
        "role": "approver",
        "http": {
            "method": "POST",
            "path": f"/api/targets/{target_id}/approve",
            "body": {"reason": "<审批理由>"},
        },
        "cli": (
            f"python -m webvuln.cli approve-target --id {target_id} "
            "--user <approver> --reason <审批理由>"
        ),
        "web": "/targets",
    }


def _decision_action(decision_id: str, required_role: str) -> dict:
    return {
        "action": "decide_attack",
        "role": required_role,
        "http": {
            "method": "POST",
            "path": "/api/approvals",
            "body": {
                "decision_id": decision_id,
                "action": "approve|reject",
                "reason": "<审批理由>",
            },
        },
        "web": "/approvals",
    }


def _resume_action(scan_id: str) -> dict:
    return {
        "action": "resume_scan",
        "role": "submitter",
        "http": {
            "method": "POST",
            "path": f"/api/scans/{scan_id}/resume",
            "body": {"sample_ids": []},
        },
        "cli": f"python -m webvuln.cli resume --scan {scan_id} --user <submitter>",
        "web": f"/scans/{scan_id}",
    }


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


class HandoffService:
    def __init__(self, scans: ScanRepository, authorizer: Authorizer,
                 evidence: EvidenceStore):
        self.scans = scans
        self.authorizer = authorizer
        self.evidence = evidence

    def snapshot(self) -> dict:
        """当前未决工作快照（只读，不写链、不代批）。"""
        report = self.evidence.verify_report()
        pending_targets = [
            {
                "target_id": t.id,
                "url": t.url,
                "submitted_by": t.submitted_by,
                "submitted_at": t.submitted_at,
                "justification": t.justification,
                "catalog_batch_id": t.catalog_batch_id,
                "required_role": "approver",
                "next_action": _target_action(t.id),
            }
            for t in self.authorizer.list_targets(TargetStatus.PENDING)
        ]
        pending_decisions = []
        for row in self.scans.pending_decisions():
            risk = row.get("risk_level") or "medium"
            role = "approver" if risk == "medium" else "signer"
            scan = self.scans.get_scan(row["scan_id"]) or {}
            pending_decisions.append({
                "decision_id": row["decision_id"],
                "scan_id": row["scan_id"],
                "scan_status": scan.get("status", ""),
                "candidate_id": row["candidate_id"],
                "target_url": row.get("target_url", ""),
                "vuln_type": row.get("vuln_type", ""),
                "function_name": row.get("function_name", ""),
                "risk_level": risk,
                "required_role": role,
                "reason": row.get("reason", ""),
                "created_at": row.get("created_at", ""),
                "evidence_anchor": self.scans.latest_evidence_hash(row["scan_id"]),
                "next_action": _decision_action(row["decision_id"], role),
            })

        interrupted_scans = []
        for row in self.scans.leaf_scans_with_status(list(INTERRUPTED_STATUSES)):
            scan_id = row["id"]
            progress = self.scans.scan_progress(scan_id)
            interrupted_scans.append({
                "scan_id": scan_id,
                "parent_scan_id": row.get("parent_scan_id") or "",
                "target_id": row.get("target_id", ""),
                "target_url": row.get("target_url") or "",
                "status": row.get("status", ""),
                "started_by": row.get("started_by", ""),
                "started_at": row.get("started_at", ""),
                "finished_at": row.get("finished_at", ""),
                "candidate_count": progress["candidates"],
                "concluded_count": progress["concluded"],
                "pending_approval_count": progress["pending"],
                "evidence_anchor": self.scans.latest_evidence_hash(scan_id),
                "required_role": "submitter",
                "next_action": _resume_action(scan_id),
            })

        # 已批准但无攻击执行记录的决策：审批人已放行，执行阶段被预算/异常打断；
        # 只列"叶子扫描"（未被续跑过的），父扫描的未竟工作已由子扫描承接。
        leaf_ids = set(self.scans.leaf_scan_ids())
        approved_unexecuted = []
        for d in self.scans.decisions_with_status():
            if d["scan_id"] not in leaf_ids:
                continue
            if d.get("approval_action") != "approve" or d.get("executed"):
                continue
            approved_unexecuted.append({
                "decision_id": d["decision_id"],
                "scan_id": d["scan_id"],
                "candidate_id": d["candidate_id"],
                "target_url": d.get("target_url") or "",
                "vuln_type": d.get("vuln_type", ""),
                "endpoint": d.get("endpoint", ""),
                "parameter": d.get("parameter", ""),
                "function_name": d.get("function_name", ""),
                "risk_level": d.get("risk_level") or "medium",
                "approved_by": d.get("approved_by") or "",
                "approved_at": d.get("approved_at") or "",
                "approval_reason": d.get("approval_reason") or "",
                "conclusion_state": d.get("conclusion_state") or "",
                "evidence_anchor": self.scans.latest_evidence_hash(d["scan_id"]),
                "required_role": "submitter",
                "next_action": _resume_action(d["scan_id"]),
            })

        backlog = {
            "pending_targets": pending_targets,
            "pending_decisions": pending_decisions,
            "interrupted_scans": interrupted_scans,
            "approved_unexecuted": approved_unexecuted,
        }
        digest = hashlib.sha256(_canonical(backlog).encode("utf-8")).hexdigest()
        return {
            "generated_at": now_iso(),
            "chain_head_hash": report["head_hash"],
            "chain_record_count": report["record_count"],
            "evidence_verified": report["verified"],
            "handoff_digest": digest,
            "pending_count": (
                len(pending_targets) + len(pending_decisions)
                + len(interrupted_scans) + len(approved_unexecuted)
            ),
            "resume_policy": RESUME_POLICY,
            **backlog,
        }

    def latest(self) -> Optional[dict]:
        """链内最近一条 handoff 记录（含其证据 id/hash），没有则返回 None。"""
        records = self.evidence.for_scan(HANDOFF_SCAN_ID)
        handoffs = [r for r in records if r.kind == "handoff"]
        if not handoffs:
            return None
        last = handoffs[-1]
        return {
            "evidence_id": last.id,
            "record_hash": last.hash,
            "prev_hash": last.prev_hash,
            "created_at": last.created_at,
            "payload": last.payload,
        }

    def seal(self) -> dict:
        """把当前堆积固化为链内 handoff 记录；内容未变时不重复追加。"""
        snap = self.snapshot()
        previous = self.latest()
        prev_digest = (previous or {}).get("payload", {}).get("handoff_digest")
        if prev_digest == snap["handoff_digest"]:
            return {
                "sealed": False,
                "reason": "backlog_unchanged",
                "evidence_id": previous["evidence_id"],
                "record_hash": previous["record_hash"],
                "handoff": snap,
            }
        record = self.evidence.append(HANDOFF_SCAN_ID, "handoff", {
            "handoff_digest": snap["handoff_digest"],
            "chain_head_before": snap["chain_head_hash"],
            "prev_handoff_hash": (previous or {}).get("record_hash", ""),
            "backlog": {
                "pending_targets": snap["pending_targets"],
                "pending_decisions": snap["pending_decisions"],
                "interrupted_scans": snap["interrupted_scans"],
                "approved_unexecuted": snap["approved_unexecuted"],
            },
            "resume_policy": RESUME_POLICY,
        })
        return {
            "sealed": True,
            "reason": "first_handoff" if previous is None else "backlog_changed",
            "evidence_id": record.id,
            "record_hash": record.hash,
            "handoff": snap,
        }
