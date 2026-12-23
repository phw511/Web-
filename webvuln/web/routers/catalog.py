"""第三方靶场公开清单的导入与批次授权接口（v1.1.8）。

两个入口对应两件不同的事，权限也分开：
- `POST /api/catalog/import`：提交人把清单落成"一个待审批目标"；
- `POST /api/catalog/{batch_id}/approve`：审批人一次授权整批样本。

批量不放宽任何既有门槛：双人审批（提交人≠审批人）、内网目标显式放行
`allow_private` 都由授权层判定，这里只做异常到 HTTP 状态码的映射。
"""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from webvuln.catalog.importer import (
    CatalogError, parse_catalog, parse_credentials, parse_lfi_markers,
)
from webvuln.container import Container
from webvuln.contracts.authz import AuthorizationError
from webvuln.models.schemas import Role
from webvuln.web.deps import get_container, get_current_user, require_role

router = APIRouter(prefix="/api/catalog", tags=["catalog"])


class CatalogImportIn(BaseModel):
    # 清单原文（前端直接传文件内容）。用对象也接受，便于 CLI/测试复用。
    catalog: dict | str
    credentials: dict | str | None = None
    # v1.1.9：LFI 成功标记旁路标注（样本编号 → 标记列表），与清单分开传，
    # 不改第三方封存的 sample_catalog.json 本体。
    lfi_markers: dict | str | None = None
    justification: str = ""
    allow_private: bool = True
    source_name: str = ""
    source_sha256: str = ""


class BatchApproveIn(BaseModel):
    reason: str
    allow_private: bool = True


@router.get("")
def list_batches(user: dict = Depends(get_current_user),
                 c: Container = Depends(get_container)):
    return c.catalog.list_imports()


@router.get("/{batch_id}")
def get_batch(batch_id: str, user: dict = Depends(get_current_user),
              c: Container = Depends(get_container)):
    row = c.catalog.get_import(batch_id)
    if row is None:
        raise HTTPException(404, f"批次不存在: {batch_id}")
    return row


@router.post("/import", status_code=201)
def import_catalog(body: CatalogImportIn,
                   user: dict = Depends(require_role(Role.SUBMITTER)),
                   c: Container = Depends(get_container)):
    try:
        bundle = parse_catalog(
            body.catalog, source_name=body.source_name,
            source_sha256=body.source_sha256,
        )
        credentials = (parse_credentials(body.credentials)
                       if body.credentials else {})
        if body.lfi_markers:
            bundle = bundle.with_lfi_markers(parse_lfi_markers(body.lfi_markers))
    except CatalogError as exc:
        raise HTTPException(400, str(exc))
    try:
        return c.catalog.import_catalog(
            user["username"], bundle, credentials,
            justification=body.justification, allow_private=body.allow_private,
        )
    except AuthorizationError as exc:
        raise HTTPException(400, str(exc))


@router.post("/{batch_id}/approve")
def approve_batch(batch_id: str, body: BatchApproveIn,
                  user: dict = Depends(require_role(Role.APPROVER)),
                  c: Container = Depends(get_container)):
    try:
        return c.catalog.approve_batch(
            user["username"], batch_id, body.reason, body.allow_private)
    except AuthorizationError as exc:
        raise HTTPException(400, str(exc))
