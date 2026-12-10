import pytest

from webvuln.contracts.authz import EgressDenied
from webvuln.models.schemas import HttpSpec


def test_unregistered_target_zero_packets(container):
    spec = HttpSpec(url="http://evil.example.com/x")
    with pytest.raises(EgressDenied):
        container.gateway.send(spec)
    assert container.transport.requests == []  # 未发包即拦截


def test_out_of_scope_path_blocked(container):
    # 根 scope "/" 在本设计中表示整站放行（扫描依赖它），
    # 故用窄 scope 演示"越范围路径拦截"：只授权 /search，请求 /admin 应被拦。
    reg = container.authorizer.submit_target(
        "sub1", "http://vuln.example.com", ["/search"], {"q": "1"}, "窄范围靶场")
    container.authorizer.approve_target("app1", reg.id, "仅授权 /search")
    spec = HttpSpec(url=reg.url + "/admin", params={"q": "1"})
    with pytest.raises(EgressDenied):
        container.gateway.send(spec)


def test_private_ip_blocked_unless_flagged(container, monkeypatch):
    """已审批但**未声明**内网地址的目标，必须在出口被拦截。

    v1.1.0 的这条测试自己就是错的：提交时写 `allow_private=True`、审批时也写
    `allow_private=True`，然后断言 200——它验证的是"声明了就放行"，却顶着
    "未声明就拦截"的名字。真正需要钉住的是相反的一面：审批通过 ≠ 可以打内网。
    """
    from webvuln.authz import egress as egress_mod
    from webvuln.contracts.authz import AuthorizationError

    monkeypatch.setattr(egress_mod, "_resolve_ip", lambda host: "127.0.0.1")
    reg = container.authorizer.submit_target(
        "sub1", "http://127.0.0.1:8081", ["/"], {"q": "1"}, "本地靶场", 
        allow_private=False)

    # 第一道闸：审批环节就拒绝"给未声明的内网目标放行"
    with pytest.raises(AuthorizationError):
        container.authorizer.approve_target("app1", reg.id, "放行", allow_private=True)

    # 第二道闸（纵深防御）：绕过审批写库后，出口仍拒绝发包。
    # 模拟"某条历史数据/外部写库把状态改成了 approved 但 allow_private=0"。
    container.db.execute(
        "UPDATE targets SET status='approved', approved_by='app1', allow_private=0"
        " WHERE id=?", (reg.id,))
    before = len(container.transport.requests)
    with pytest.raises(EgressDenied):
        container.gateway.send(HttpSpec(url=reg.url, params={"q": "1"}))
    assert len(container.transport.requests) == before   # 拦截发生在发包前


def test_private_ip_allowed_after_explicit_flag(container, monkeypatch):
    """对照：提交时声明 + 审批时显式放行，才允许打回环地址。"""
    from webvuln.authz import egress as egress_mod

    monkeypatch.setattr(egress_mod, "_resolve_ip", lambda host: "127.0.0.1")
    reg = container.authorizer.submit_target(
        "sub1", "http://127.0.0.1:8081", ["/"], {"q": "1"}, "本地靶场",
        allow_private=True)
    with pytest.raises(EgressDenied):
        container.gateway.send(HttpSpec(url=reg.url, params={"q": "1"}))
    container.authorizer.approve_target("app1", reg.id, "本地靶场", allow_private=True)
    resp = container.gateway.send(HttpSpec(url=reg.url, params={"q": "1"}))
    assert resp.status_code == 200


def test_same_person_cannot_approve(container):
    from webvuln.contracts.authz import AuthorizationError
    reg = container.authorizer.submit_target(
        "sub1", "http://t2.example.com", ["/"], {}, "自审测试")
    with pytest.raises(AuthorizationError):
        container.authorizer.approve_target("sub1", reg.id, "自己批自己")
