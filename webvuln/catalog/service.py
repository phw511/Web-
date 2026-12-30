"""清单导入的落库与批次授权。

为什么要有"批次"这一层：正式实验是 2 组 × 40 样本 × 3 轮 = 240 次运行，
而平台的审批单位是"一个目标"。40 条样本同属一个 origin，天然只能注册成
一个目标（`targets.url` 唯一），样本级信息（编号、参数名、是否需要登录）
必须另存；审批也必须一次覆盖整批，否则审批人要点 40 次、每轮再点 40 次。

但"批量"不等于"免责"：
- 双人审批照旧——提交人与审批人不得为同一人，判定仍在授权层；
- 内网目标照旧要显式放行 `allow_private`；
- 每个批次落一条 `catalog_imports` 记录，审批记录带同一个 `batch_id`，
  谁在哪一刻批准了哪一批、依据什么理由，事后单条 SQL 就能查全。
"""
from __future__ import annotations

import json
from typing import Optional

from webvuln.authz.service import AuthorizerService
from webvuln.catalog.importer import (
    DEFAULT_IDENTITY_A_ROLE, DEFAULT_IDENTITY_B_ROLE, CatalogBundle,
    CatalogError, CatalogSample, extract_id_hints,
)
from webvuln.contracts.authz import AuthorizationError
from webvuln.contracts.discovery import DiscoveredEndpoint
from webvuln.db.database import Database
from webvuln.models.schemas import TargetRegistration, now_iso, uid


class CatalogService:
    def __init__(self, db: Database, authorizer: AuthorizerService):
        self.db = db
        self.authorizer = authorizer

    # ---------------------------------------------------------------- 导入
    def import_catalog(
        self,
        username: str,
        bundle: CatalogBundle,
        credentials: Optional[dict[str, dict[str, str]]] = None,
        justification: str = "",
        allow_private: bool = True,
    ) -> dict:
        """把清单落成一个目标 + 一条批次记录，状态仍是 pending（等审批人）。"""
        credentials = credentials or {}
        warnings: list[str] = []

        def headers_for(role: str) -> dict[str, str]:
            account = next(
                (a for a in bundle.accounts if a.get("role") == role), None)
            if account is None:
                return {}
            name = str(account.get("username") or "")
            headers = credentials.get(name) or {}
            if not headers and role in (DEFAULT_IDENTITY_A_ROLE, DEFAULT_IDENTITY_B_ROLE):
                warnings.append(
                    f"账号 {name}（{role}）未注入令牌：需要登录态的样本只能做匿名探测，"
                    "越权类结论最高为「疑似」"
                )
            return dict(headers)

        auth_a = headers_for(DEFAULT_IDENTITY_A_ROLE)
        auth_b = headers_for(DEFAULT_IDENTITY_B_ROLE)
        missing_roles = sorted({
            s.account_role for s in bundle.auth_required_samples()
            if s.account_role and not (auth_a if s.account_role == DEFAULT_IDENTITY_A_ROLE
                                       else auth_b)
        })
        if missing_roles:
            warnings.append(
                f"以下角色缺少令牌，其登录态样本无法验证：{', '.join(missing_roles)}"
            )

        batch_id = uid("cbl")
        summary = bundle.summary()
        if not justification.strip():
            digest = (bundle.source_sha256 or "")[:16]
            justification = (
                f"第三方靶场公开清单 {bundle.testbed_version or 'unknown'}"
                f"（规则书 {bundle.rules_version or 'unknown'}，mode={bundle.mode or 'unknown'}），"
                f"样本 {len(bundle.samples)} 条，清单 SHA-256 {digest}…，"
                f"allowed_hosts={bundle.allowed_hosts}"
            )

        # v1.1.9：清单声明（样本字段 + 旁路标注文件）的 LFI 成功标记随目标落库，
        # 由检测引擎透传到 LFI 检测器与中危审批后的探针（targets.lfi_markers）。
        markers = bundle.all_lfi_markers()
        if not markers:
            # v1.1.10：没有标注时显式提示。受限正文类样本（返回业务正文而非
            # 系统文件行/flag{...}/key=[value] 等通用特征）只能靠第三方标注确认。
            warnings.append(
                "未提供 LFI 成功标记（lfi_markers）：受限正文类样本无法只靠通用"
                "特征可靠确认，需要第三方随公开包下发标注文件，并通过 "
                "--lfi-markers（或 API 的 lfi_markers 参数）导入"
            )
        # v1.1.14：清单账号声明的资源编号（含他人资源）作为 IDOR 发现线索透传，
        # 检测器仍须完成对象性差分与双身份对照，线索本身不构成证据。
        resource_ids = sorted({
            str(rid).strip()
            for account in bundle.accounts
            for rid in (account.get("owns_resources") or [])
            if str(rid).strip()
        })
        try:
            target = self.authorizer.submit_target(
                username, bundle.origin, bundle.scope_paths(), {},
                justification, allow_private,
                auth_headers_a=auth_a, auth_headers_b=auth_b,
                catalog_batch_id=batch_id,
                lfi_markers=markers,
                owns_resources=resource_ids,
            )
        except AuthorizationError as exc:
            # 同一 origin 重复导入是常见误操作：给出批次号指向而不是干巴巴报错
            existing = self.db.one(
                "SELECT id, mode, testbed_version, imported_at, approved_by"
                " FROM catalog_imports WHERE target_id IN"
                " (SELECT id FROM targets WHERE url = ?)", (bundle.origin,))
            if existing:
                raise AuthorizationError(
                    f"该靶场已导入过：批次 {existing['id']}"
                    f"（{existing['mode']}/{existing['testbed_version']}，"
                    f"{existing['imported_at']}，"
                    f"{'已批准' if existing['approved_by'] else '待审批'}）"
                ) from exc
            raise

        self.db.execute(
            "INSERT INTO catalog_imports(id,target_id,mode,testbed_version,rules_version,"
            "sample_count,samples,accounts,allowed_hosts,registered_probes,source_sha256,"
            "source_name,written_authz_scope,imported_by,imported_at)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (batch_id, target.id, bundle.mode, bundle.testbed_version,
             bundle.rules_version, len(bundle.samples),
             json.dumps([s.to_dict() for s in bundle.samples], ensure_ascii=False),
             json.dumps(summary["accounts"], ensure_ascii=False),
             json.dumps(bundle.allowed_hosts, ensure_ascii=False),
             json.dumps(bundle.registered_probes, ensure_ascii=False),
             bundle.source_sha256, bundle.source_name,
             bundle.written_authz_scope, username, now_iso()),
        )
        return {
            "batch_id": batch_id,
            "target_id": target.id,
            "target_url": target.url,
            "status": target.status.value,
            "sample_count": len(bundle.samples),
            "auth_required": len(bundle.auth_required_samples()),
            "scope_paths": bundle.scope_paths(),
            "identity_a": bool(auth_a),
            "identity_b": bool(auth_b),
            "lfi_markers": list(target.lfi_markers),
            "justification": justification,
            "warnings": warnings,
            "summary": summary,
        }

    # ---------------------------------------------------------------- 查询
    def list_imports(self) -> list[dict]:
        rows = self.db.query(
            "SELECT c.*, t.status AS target_status, t.url AS target_url"
            " FROM catalog_imports c LEFT JOIN targets t ON t.id = c.target_id"
            " ORDER BY c.imported_at DESC"
        )
        return [self._public_row(r) for r in rows]

    def get_import(self, batch_id: str) -> Optional[dict]:
        row = self.db.one(
            "SELECT c.*, t.status AS target_status, t.url AS target_url"
            " FROM catalog_imports c LEFT JOIN targets t ON t.id = c.target_id"
            " WHERE c.id = ?", (batch_id,))
        return self._public_row(row) if row else None

    @staticmethod
    def _public_row(row: dict) -> dict:
        out = dict(row)
        for key in ("samples", "accounts", "allowed_hosts", "registered_probes"):
            try:
                out[key] = json.loads(out.get(key) or "[]")
            except (TypeError, ValueError):
                out[key] = []
        return out

    # ---------------------------------------------------------------- 批次授权
    def approve_batch(
        self, actor: str, batch_id: str, reason: str, allow_private: bool = False
    ) -> dict:
        """一次授权覆盖整批样本；逐条记录仍写入 approvals（带同一 batch_id）。"""
        row = self.db.one(
            "SELECT c.*, t.url AS target_url FROM catalog_imports c"
            " LEFT JOIN targets t ON t.id = c.target_id WHERE c.id = ?", (batch_id,))
        if row is None:
            raise AuthorizationError(f"批次不存在: {batch_id}")
        if row["approved_by"]:
            raise AuthorizationError(
                f"该批次已由 {row['approved_by']} 于 {row['approved_at']} 批准，不重复授权"
            )
        if not reason.strip():
            raise AuthorizationError("审批必须填写理由（谁、何时、为什么放行整批样本）")

        targets = self._public_row(row)
        record = self.authorizer.approve_target(
            actor, row["target_id"], reason, allow_private, batch_id=batch_id,
        )
        self.db.execute(
            "UPDATE catalog_imports SET approved_by=?, approved_at=?, approve_reason=?"
            " WHERE id=?",
            (actor, now_iso(), reason, batch_id),
        )
        return {
            "batch_id": batch_id,
            "target_id": row["target_id"],
            "target_url": targets.get("target_url"),
            "sample_count": row["sample_count"],
            "approved_by": actor,
            "approval_id": record.id,
            "covered_samples": [s.get("sample_id") for s in targets["samples"]],
        }

    # ---------------------------------------------------------------- 扫描面
    def samples_for_target(self, target_id: str) -> tuple[str, list[CatalogSample]]:
        row = self.db.one(
            "SELECT id, samples FROM catalog_imports WHERE target_id = ?"
            " ORDER BY imported_at DESC", (target_id,))
        if not row:
            return "", []
        try:
            raw = json.loads(row["samples"] or "[]")
        except (TypeError, ValueError):
            raw = []
        return row["id"], [CatalogSample.from_dict(s) for s in raw]

    def endpoints_for(self, target: TargetRegistration,
                      sample_ids: Optional[list[str]] = None) -> list[DiscoveredEndpoint]:
        """导入过清单的目标，扫描面就是登记样本本身，不再交给爬虫。

        理由不只是"省事"：第三方书面授权只覆盖已登记路径与参数，爬虫顺手
        发现的未登记路径哪怕没打 payload 也属于越界。用清单当扫描面，
        顺带把"每个样本编号对应哪次请求"钉死，样本级指标才对得上账。

        `sample_ids` 用于"一次运行 = 一个样本"的实验口径；编号不存在时返回
        空列表，由调用方明确报错，而不是悄悄退化成一整批。
        """
        batch_id, samples = self.samples_for_target(target.id)
        if not samples:
            return []
        if sample_ids:
            wanted = [str(s) for s in sample_ids]
            known = {s.sample_id for s in samples}
            missing = [s for s in wanted if s not in known]
            if missing:
                raise AuthorizationError(
                    f"批次 {batch_id} 中不存在样本：{missing}")
            samples = [s for s in samples if s.sample_id in set(wanted)]
        origin = target.url.rstrip("/")
        return [
            DiscoveredEndpoint(
                url=f"{origin}{s.path}", params=s.param_map(),
                source=f"catalog:{batch_id}:{s.sample_id}", depth=0,
                form_method=s.method if s.method in ("GET", "POST") else "GET",
                # v1.1.10：说明/请求模板里的对象编号作为 IDOR 发现线索透传。
                id_hints=extract_id_hints(s.input_description, s.request_template),
            )
            for s in samples
        ]


__all__ = ["CatalogService", "CatalogError", "CatalogBundle"]
