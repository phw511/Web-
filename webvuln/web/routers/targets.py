from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from webvuln.container import Container
from webvuln.contracts.authz import AuthorizationError
from webvuln.models.schemas import Role, TargetStatus
from webvuln.web.deps import get_container, get_current_user, require_role

router = APIRouter(prefix="/api/targets", tags=["targets"])


class TargetIn(BaseModel):
    url: str
    scope_paths: list[str] = ["/"]
    base_params: dict[str, str] = {}
    justification: str = ""
    allow_private: bool = False
    # v1.1.1（D3）：越权判断需要"用户 A 能否读到用户 B 的对象"。
    # 两套凭证都以请求头形式提供（Cookie / Authorization 均可）。只填 A 时
    # 越权结论最高为"疑似"，不会被确认为已复现。
    auth_headers_a: dict[str, str] = {}
    auth_headers_b: dict[str, str] = {}


class ApproveIn(BaseModel):
    reason: str
    allow_private: bool = False


def _target_dict(t):
    data = t.model_dump()
    # 凭证只在注册/授权链路里使用，列表接口不回显具体值（只说明"配了几套"），
    # 避免任何有读权限的人都拿到别人的会话凭证。
    data["auth_a_configured"] = bool(t.auth_headers_a)
    data["auth_b_configured"] = bool(t.auth_headers_b)
    data.pop("auth_headers_a", None)
    data.pop("auth_headers_b", None)
    return data


@router.get("")
def list_targets(status: TargetStatus | None = None,
                 user: dict = Depends(get_current_user),
                 c: Container = Depends(get_container)):
    return [_target_dict(t) for t in c.authorizer.list_targets(status)]


@router.post("", status_code=201)
def submit_target(body: TargetIn,
                  user: dict = Depends(require_role(Role.SUBMITTER)),
                  c: Container = Depends(get_container)):
    try:
        reg = c.authorizer.submit_target(
            user["username"], body.url, body.scope_paths, body.base_params,
            body.justification, body.allow_private,
            auth_headers_a=body.auth_headers_a,
            auth_headers_b=body.auth_headers_b,
        )
    except AuthorizationError as e:
        raise HTTPException(400, str(e))
    return _target_dict(reg)


@router.post("/{target_id}/approve")
def approve_target(target_id: str, body: ApproveIn,
                   user: dict = Depends(require_role(Role.APPROVER)),
                   c: Container = Depends(get_container)):
    try:
        rec = c.authorizer.approve_target(
            user["username"], target_id, body.reason, body.allow_private
        )
    except AuthorizationError as e:
        raise HTTPException(400, str(e))
    return rec.model_dump()


@router.post("/{target_id}/reject")
def reject_target(target_id: str, body: ApproveIn,
                  user: dict = Depends(require_role(Role.APPROVER)),
                  c: Container = Depends(get_container)):
    try:
        rec = c.authorizer.reject_target(user["username"], target_id, body.reason)
    except AuthorizationError as e:
        raise HTTPException(400, str(e))
    return rec.model_dump()
