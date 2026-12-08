from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from webvuln.container import Container
from webvuln.contracts.authz import AuthorizationError
from webvuln.models.schemas import Role
from webvuln.web.deps import get_container, get_current_user, require_role

router = APIRouter(prefix="/api/conclusions", tags=["conclusions"])


class SignIn(BaseModel):
    note: str


@router.get("")
def list_conclusions(scan_id: str | None = None,
                     user: dict = Depends(get_current_user),
                     c: Container = Depends(get_container)):
    # 查询收归仓储：路由只做鉴权与转发（同一口径只有一份实现）
    return c.conclusions.list(scan_id)


@router.post("/{conclusion_id}/sign")
def sign(conclusion_id: str, body: SignIn,
         user: dict = Depends(require_role(Role.SIGNER)),
         c: Container = Depends(get_container)):
    try:
        c.pipeline.sign_conclusion(user["username"], conclusion_id, body.note)
    except (AuthorizationError, ValueError) as e:
        raise HTTPException(400, str(e))
    return {"signed": conclusion_id, "by": user["username"]}
