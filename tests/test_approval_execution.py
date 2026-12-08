"""中危审批"批准后执行"路径的回归测试。

v0.2.0 的测试只覆盖了"否决"分支，导致批准路径里
"把数据库行 dict 当域对象传给攻击函数"的缺陷长期潜伏：
一旦有人在界面上点"批准执行"，就会 AttributeError。
本文件专门盯住这条路径。
"""
from __future__ import annotations

from webvuln.models.schemas import ResponseSnapshot


class LfiVulnerableTransport:
    """只暴露 LFI（中危）：非穿越请求返回普通页面，穿越请求返回口令文件特征。"""

    def __init__(self):
        self.requests = []

    def send(self, spec):
        self.requests.append(spec)
        if "../../../../etc/passwd" in spec.params.get("q", ""):
            return ResponseSnapshot(
                status_code=200,
                body="root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www",
            )
        return ResponseSnapshot(status_code=200, body="Welcome. page rendered.")


def _prepare(container):
    transport = LfiVulnerableTransport()
    container.gateway.transport = transport
    registration = container.authorizer.submit_target(
        "sub1", "http://lfi.example.com", ["/"], {"q": "home"}, "LFI 靶场")
    container.authorizer.approve_target("app1", registration.id, "授权材料齐全")
    result = container.pipeline.run_scan(registration.id, "sub1")
    decision = container.db.one("SELECT * FROM decisions WHERE risk_level='medium'")
    return transport, result, decision


def test_approve_medium_risk_executes_and_confirms(container):
    transport, result, decision = _prepare(container)
    assert result["pending_approval"] == 1
    before = len(transport.requests)

    conclusion = container.pipeline.execute_approved(
        "app1", decision["id"], "approve", "靶场授权，放行 LFI 只读验证",
        actor_role="approver",
    )

    assert conclusion.state.value == "CONFIRMED"
    assert len(transport.requests) > before          # 真的发了攻击请求
    assert container.db.one("SELECT COUNT(*) AS n FROM attack_runs")["n"] == 1


def test_approve_records_approval_evidence(container):
    _, result, decision = _prepare(container)
    container.pipeline.execute_approved(
        "app1", decision["id"], "approve", "放行理由：靶场只读验证", actor_role="approver")

    kinds = [record.kind for record in container.evidence.for_scan(result["scan_id"])]
    assert "approval" in kinds
    assert "state_change" in kinds
    approval = container.db.one(
        "SELECT * FROM approvals WHERE kind='attack' AND ref_id=?", (decision["id"],))
    assert approval["actor"] == "app1"
    assert "靶场只读验证" in approval["reason"]


def test_cannot_approve_twice(container):
    _, _, decision = _prepare(container)
    container.pipeline.execute_approved(
        "app1", decision["id"], "approve", "首次放行", actor_role="approver")
    try:
        container.pipeline.execute_approved(
            "app1", decision["id"], "approve", "重复放行", actor_role="approver")
    except Exception as exc:
        assert "不可重复" in str(exc)
    else:
        raise AssertionError("重复审批执行必须被拒绝")


def test_approver_role_required_for_medium(container):
    _, _, decision = _prepare(container)
    # submitter 无权放行中危：分级判定只在授权层一份
    try:
        container.pipeline.execute_approved(
            "sub1", decision["id"], "approve", "越权放行", actor_role="submitter")
    except Exception as exc:
        assert "权限" in str(exc) or "审批" in str(exc) or "角色" in str(exc)
    else:
        raise AssertionError("submitter 不应被允许放行中危攻击")
