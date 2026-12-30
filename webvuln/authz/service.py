"""授权控制层实现：目标注册双人审批、分级放行、审批证据留痕。"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Optional

from webvuln.contracts.authz import ApprovalForbidden, AuthorizationError, Authorizer
from webvuln.authz import egress as egress_mod
from webvuln.authz.egress import EgressGateway, is_restricted_ip
from webvuln.db.database import Database
from webvuln.models.schemas import (
    ApprovalKind, ApprovalRecord, RiskLevel, Role, TargetRegistration, TargetStatus,
    now_iso, uid,
)

APPROVAL_VALIDITY_DAYS = 30


def _json_dict(raw) -> dict:
    """把库里的 JSON 文本读成 dict；空值/坏值一律当空 dict。

    凭证列是新加的（迁移 v4），旧库读出来是缺省 '{}'，不能让旧数据把
    `get_target` 打挂——那会让既有扫描全部失效。
    """
    if not raw:
        return {}
    if isinstance(raw, dict):
        return raw
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return {str(k): str(v) for k, v in parsed.items()} if isinstance(parsed, dict) else {}


def _json_list(raw) -> list[str]:
    """把库里的 JSON 文本读成字符串列表；空值/坏值一律当空列表。"""
    if not raw:
        return []
    if isinstance(raw, (list, tuple)):
        return [str(v) for v in raw if str(v).strip()]
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        return []
    if not isinstance(parsed, list):
        return []
    return [str(v) for v in parsed if str(v).strip()]


def _row_to_target(row: dict) -> TargetRegistration:
    return TargetRegistration(
        id=row["id"], url=row["url"],
        scope_paths=json.loads(row["scope"]),
        base_params=json.loads(row["base_params"]),
        justification=row["justification"], status=row["status"],
        submitted_by=row["submitted_by"], submitted_at=row["submitted_at"],
        approved_by=row["approved_by"], approved_at=row["approved_at"],
        expires_at=row["expires_at"], allow_private=bool(row["allow_private"]),
        auth_headers_a=_json_dict(row.get("auth_headers_a")),
        auth_headers_b=_json_dict(row.get("auth_headers_b")),
        # 旧库没有这一列，迁移后默认空串；`.get` 是为了让"未迁移的库"
        # 也能读出来（宁可批次号丢失，也不让整个目标列表打不开）。
        catalog_batch_id=row.get("catalog_batch_id") or "",
        lfi_markers=_json_list(row.get("lfi_markers")),
        owns_resources=_json_list(row.get("owns_resources")),
    )


class AuthorizerService(Authorizer):
    def __init__(self, db: Database):
        self.db = db

    # ---- 目标注册与双人审批（计划书 4.3） ----
    def submit_target(
        self, username: str, url: str, scope_paths: list[str],
        base_params: dict, justification: str, allow_private: bool = False,
        auth_headers_a: Optional[dict] = None,
        auth_headers_b: Optional[dict] = None,
        catalog_batch_id: str = "",
        lfi_markers: Optional[list[str]] = None,
        owns_resources: Optional[list[str]] = None,
    ) -> TargetRegistration:
        origin = EgressGateway.origin_of(url)
        if self.db.one("SELECT id FROM targets WHERE url = ?", (origin,)):
            raise AuthorizationError(f"目标已存在: {origin}")
        markers = [str(m).strip() for m in (lfi_markers or []) if str(m).strip()]
        resource_ids = sorted({str(m).strip() for m in (owns_resources or [])
                               if str(m).strip()})
        reg = TargetRegistration(
            id=uid("tgt"), url=origin, scope_paths=scope_paths or ["/"],
            base_params=base_params, justification=justification,
            submitted_by=username, submitted_at=now_iso(),
            allow_private=allow_private,
            auth_headers_a=dict(auth_headers_a or {}),
            auth_headers_b=dict(auth_headers_b or {}),
            catalog_batch_id=catalog_batch_id,
            lfi_markers=markers,
            owns_resources=resource_ids,
        )
        self.db.execute(
            "INSERT INTO targets(id,url,scope,base_params,justification,status,"
            "submitted_by,submitted_at,allow_private,auth_headers_a,auth_headers_b,"
            "catalog_batch_id,lfi_markers,owns_resources) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (reg.id, reg.url, json.dumps(reg.scope_paths),
             json.dumps(reg.base_params), justification, reg.status.value,
             username, reg.submitted_at, int(allow_private),
             json.dumps(reg.auth_headers_a, ensure_ascii=False),
             json.dumps(reg.auth_headers_b, ensure_ascii=False),
             catalog_batch_id,
             json.dumps(markers, ensure_ascii=False),
             json.dumps(resource_ids, ensure_ascii=False)),
        )
        return reg

    def _get_row(self, target_id: str) -> dict:
        row = self.db.one("SELECT * FROM targets WHERE id = ?", (target_id,))
        if row is None:
            raise AuthorizationError(f"目标不存在: {target_id}")
        return row

    def approve_target(
        self, actor: str, target_id: str, reason: str, allow_private: bool = False,
        batch_id: str = "",
    ) -> ApprovalRecord:
        row = self._get_row(target_id)
        if row["submitted_by"] == actor:
            raise AuthorizationError("提交人与审批人不得为同一人（双人审批，计划书 4.3）")
        host = row["url"].split("://", 1)[1].split(":")[0].split("/")[0]
        ip = egress_mod._resolve_ip(host)
        private = is_restricted_ip(ip)
        if private and not (allow_private and row["allow_private"]):
            raise AuthorizationError(
                "目标为内网/保留地址，须提交时声明 allow_private 且审批时显式放行"
            )
        expires = (datetime.now(timezone.utc) + timedelta(days=APPROVAL_VALIDITY_DAYS)).isoformat()
        self.db.execute(
            "UPDATE targets SET status=?, approved_by=?, approved_at=?, expires_at=?,"
            " allow_private=? WHERE id=?",
            (TargetStatus.APPROVED.value, actor, now_iso(), expires,
             int(bool(allow_private and private)) if private else int(row["allow_private"]),
             target_id),
        )
        return self._record(ApprovalKind.TARGET, target_id, "approve", actor, reason,
                            batch_id=batch_id)

    def reject_target(self, actor: str, target_id: str, reason: str,
                      batch_id: str = "") -> ApprovalRecord:
        row = self._get_row(target_id)
        if row["submitted_by"] == actor:
            raise AuthorizationError("提交人与审批人不得为同一人")
        self.db.execute(
            "UPDATE targets SET status=?, approved_by=?, approved_at=? WHERE id=?",
            (TargetStatus.REJECTED.value, actor, now_iso(), target_id),
        )
        return self._record(ApprovalKind.TARGET, target_id, "reject", actor, reason,
                            batch_id=batch_id)

    def get_target(self, target_id: str) -> Optional[TargetRegistration]:
        row = self.db.one("SELECT * FROM targets WHERE id = ?", (target_id,))
        return _row_to_target(row) if row else None

    def list_targets(self, status: Optional[TargetStatus] = None) -> list[TargetRegistration]:
        if status:
            rows = self.db.query("SELECT * FROM targets WHERE status=? ORDER BY submitted_at DESC", (status.value,))
        else:
            rows = self.db.query("SELECT * FROM targets ORDER BY submitted_at DESC")
        return [_row_to_target(r) for r in rows]

    # ---- 攻击审批（分级放行的证据留痕，计划书 4.1） ----
    def _record(self, kind: ApprovalKind, ref_id: str, action: str,
                actor: str, reason: str, batch_id: str = "") -> ApprovalRecord:
        rec = ApprovalRecord(
            id=uid("apv"), kind=kind, ref_id=ref_id, action=action,
            actor=actor, reason=reason, created_at=now_iso(),
        )
        # v1.1.8：批量授权也逐条落 approvals，用 batch_id 把"一次授权覆盖的
        # 整批样本"串起来——批量不能等于"只留一条总记录"，否则抽查其中一条
        # 审批时看不到它对哪个批次生效。
        self.db.execute(
            "INSERT INTO approvals(id,kind,ref_id,action,actor,reason,created_at,batch_id)"
            " VALUES(?,?,?,?,?,?,?,?)",
            (rec.id, rec.kind.value, rec.ref_id, rec.action, rec.actor,
             rec.reason, rec.created_at, batch_id),
        )
        return rec

    def record_attack_approval(
        self, actor: str, decision_id: str, action: str, reason: str
    ) -> ApprovalRecord:
        if not reason.strip():
            raise AuthorizationError("审批必须填写理由（谁、何时、为什么放行）")
        return self._record(ApprovalKind.ATTACK, decision_id, action, actor, reason)

    def attack_approved(self, decision_id: str) -> bool:
        row = self.db.one(
            "SELECT 1 FROM approvals WHERE kind='attack' AND ref_id=? AND action='approve'",
            (decision_id,),
        )
        return row is not None

    # ---- 分级放行的唯一判定处（计划书 4.1） ----
    def assert_approval_allowed(self, actor_role: str, risk_level: str) -> None:
        """中危→approver、高危→signer；admin 兜底。低危由 Agent 自动放行，不经此处。

        此前该规则只写在 Web 路由里（HTTP 层），`Pipeline.execute_approved`
        可被 CLI/内部调用绕过。规则下沉到授权层后，路由只负责把异常映射成 403。
        """
        if actor_role == Role.ADMIN.value:
            return
        if risk_level == RiskLevel.MEDIUM.value:
            needed = Role.APPROVER
        elif risk_level == RiskLevel.HIGH.value:
            needed = Role.SIGNER
        else:
            # 低危不该走到人工审批；出现即说明调用方逻辑有误，明确拒绝而不是静默放行
            raise ApprovalForbidden(
                f"风险级别 {risk_level!r} 不属于人工审批范围（低危由 Agent 自动放行）"
            )
        if actor_role != needed.value:
            raise ApprovalForbidden(f"{risk_level} 风险需 {needed.value} 角色审批（当前 {actor_role}）")
