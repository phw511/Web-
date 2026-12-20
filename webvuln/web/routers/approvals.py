from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from webvuln.container import Container
from webvuln.contracts.authz import ApprovalForbidden, AuthorizationError
from webvuln.contracts.budget import BudgetExceeded
from webvuln.web.deps import get_container, get_current_user

router = APIRouter(prefix="/api/approvals", tags=["approvals"])


class DecisionIn(BaseModel):
    decision_id: str
    action: str          # approve / reject
    reason: str


@router.get("/pending")
def pending(user: dict = Depends(get_current_user),
            c: Container = Depends(get_container)):
    """中高危且未审批、未执行的决策单。

    SQL 已收归 `ScanRepository.pending_decisions()`：路由层只做鉴权与转发，
    避免"同一份判定逻辑在路由和仓储各写一遍"（口径漂移的根源）。
    """
    return c.scans.pending_decisions()


@router.post("")
def decide(body: DecisionIn,
           user: dict = Depends(get_current_user),
           c: Container = Depends(get_container)):
    if body.action not in ("approve", "reject"):
        raise HTTPException(400, "action 必须为 approve/reject")
    # 分级放行的判定规则只在授权层（authz.service）一份，路由只透传角色并映射异常：
    # 角色不足 → 403；其他授权/业务错误 → 400。此前规则写在本文件里，CLI 可绕过。
    try:
        con = c.pipeline.execute_approved(
            user["username"], body.decision_id, body.action, body.reason,
            actor_role=user["role"],
        )
    except ApprovalForbidden as e:
        raise HTTPException(403, str(e))
    except BudgetExceeded as e:
        # v1.1.6：预算超限不是鉴权问题也不是参数问题。编排层已把该候选落
        # INCOMPLETE 并写了 budget_exceeded 证据，这里给一个可读的 409，
        # 而不是让审批人收到 500。
        raise HTTPException(409, f"该样本预算已用尽，本次审批未执行：{e}")
    except (AuthorizationError, ValueError) as e:
        raise HTTPException(400, str(e))
    return con.model_dump()
