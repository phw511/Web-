from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from webvuln.container import Container
from webvuln.contracts.authz import AuthorizationError
from webvuln.models.schemas import Role
from webvuln.web.deps import get_container, get_current_user, require_role

router = APIRouter(prefix="/api/scans", tags=["scans"])


class ScanIn(BaseModel):
    target_id: str
    # v1.1.8：清单导入的目标按"一次运行 = 一个样本"执行，由调用方指定编号；
    # 留空表示该目标登记的全部样本（手工注册的目标忽略此字段）。
    sample_ids: list[str] = []


class ResumeIn(BaseModel):
    # 续跑默认沿用原扫描的清单样本编号；显式传入则覆盖
    sample_ids: list[str] = []


@router.post("", status_code=201)
def run_scan(body: ScanIn,
             user: dict = Depends(require_role(Role.SUBMITTER)),
             c: Container = Depends(get_container)):
    try:
        return c.pipeline.run_scan(body.target_id, user["username"],
                                   sample_ids=body.sample_ids or None)
    except AuthorizationError as e:
        raise HTTPException(400, str(e))


@router.post("/{scan_id}/resume", status_code=201)
def resume_scan(scan_id: str, body: ResumeIn,
                user: dict = Depends(require_role(Role.SUBMITTER)),
                c: Container = Depends(get_container)):
    """续跑中断/已批未执行完的扫描（v1.1.13）：新建子扫描，旧扫描与证据不变。

    仅 submitter/admin 可发起；沿用已批准目标与已批准决策，已执行过的攻击
    不重复发送，剩余候选继续。绝不代行审批。
    """
    try:
        return c.pipeline.resume_scan(
            scan_id, user["username"], sample_ids=body.sample_ids or None,
        )
    except (AuthorizationError, ValueError) as e:
        raise HTTPException(400, str(e))


@router.get("")
def list_scans(user: dict = Depends(get_current_user),
               c: Container = Depends(get_container)):
    return c.scans.list_scans()


@router.get("/{scan_id}")
def get_scan(scan_id: str,
             user: dict = Depends(get_current_user),
             c: Container = Depends(get_container)):
    summary = c.reporter.summary(scan_id)
    replay = c.pipeline.replay(scan_id)
    return {"summary": summary, "evidence": replay}
