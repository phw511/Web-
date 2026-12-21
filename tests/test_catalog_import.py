"""v1.1.8：第三方公开清单导入 + 批次授权 + 扫描面收敛。

这组用例守的是跨组对照实验（2 组 × 40 样本 × 3 轮）能不能跑得动、跑得对：
- 清单是别人给的文件，结构/授权/唯一性任一不合规都必须当场拒绝，
  否则错误会一路漂到指标里，变成"平台漏报"；
- 40 条样本同属一个 origin，只能注册成一个目标，样本级信息必须另存；
- 审批要能一次覆盖整批，但双人审批与"内网目标显式放行"两条不能松；
- 一次运行只允许打一个样本——扫描面若被爬虫顺手扩展，样本级漏报无法归因，
  而且会越出第三方书面授权的登记路径。
"""
from __future__ import annotations

import json

import pytest

from webvuln.catalog.importer import (
    CatalogError, parse_catalog, parse_credentials,
)
from webvuln.contracts.authz import AuthorizationError
from webvuln.lab.semantic_site import SemanticSite


def _sample(sid="S001", path="/search", params=("q",), auth=False, role="user_std"):
    return {
        "sample_id": sid, "method": "GET", "path": path,
        "params": list(params), "requires_auth": auth, "account_role": role,
        "request_template": f"GET {path}",
        "input_description": f"{sid} 说明",
    }


def _catalog(samples=None, base_url="http://vuln.example.com", **override):
    samples = samples if samples is not None else [
        _sample("S001", "/search", ("q",)),
        _sample("S002", "/ping", ()),
    ]
    data = {
        "testbed_version": "formal-testbed-v1.0.0",
        "rules_version": "v3.0",
        "mode": "practice",
        "sample_count": len(samples),
        "target": {
            "name": "third-party-practice-testbed",
            "base_url": base_url,
            "allowed_hosts": ["vuln.example.com"],
            "registered_probes": ["/.env"],
            "written_authz_scope": "仅允许 GET/HEAD/OPTIONS/POST 访问已登记接口",
        },
        "accounts_summary": [
            {"role": "user_std", "username": "u_std", "owns_resources": ["1001"]},
            {"role": "user_mgr", "username": "u_mgr", "owns_resources": ["1002"]},
        ],
        "samples": samples,
    }
    data.update(override)
    return data


# ------------------------------------------------------------------ 解析与校验
def test_parse_ok_exposes_origin_and_scope():
    bundle = parse_catalog(_catalog())
    assert bundle.origin == "http://vuln.example.com"
    assert bundle.scope_paths() == ["/search", "/ping"]
    assert bundle.auth_required_samples() == []


def test_parse_rejects_sample_count_mismatch():
    data = _catalog()
    data["sample_count"] = 40
    with pytest.raises(CatalogError, match="sample_count=40 与实际条数 2 不一致"):
        parse_catalog(data)


def test_parse_rejects_method_outside_written_scope():
    data = _catalog(samples=[_sample("S001"), _sample("S002")])
    data["samples"][1]["method"] = "DELETE"
    with pytest.raises(CatalogError, match="不在书面授权范围"):
        parse_catalog(data)


def test_parse_rejects_host_outside_allowed_hosts():
    with pytest.raises(CatalogError, match="不在 allowed_hosts"):
        parse_catalog(_catalog(base_url="http://127.0.0.1:19001"))


def test_parse_rejects_duplicate_sample_id():
    data = _catalog(samples=[_sample("S001"), _sample("S001", "/other")])
    with pytest.raises(CatalogError, match="sample_id 重复"):
        parse_catalog(data)


def test_parse_rejects_duplicate_route():
    data = _catalog(samples=[_sample("S001"), _sample("S002")])
    with pytest.raises(CatalogError, match="重复登记同一端点"):
        parse_catalog(data)


def test_parse_rejects_empty_catalog():
    with pytest.raises(CatalogError, match="缺少 samples"):
        parse_catalog({"sample_count": 0, "target": {"base_url": "http://a.example.com"}})


def test_credentials_reject_password_style_payload():
    """凭据只接受"账号 → 请求头"，不做登录；套一层密码就报错，避免多存秘密。"""
    with pytest.raises(CatalogError, match="必须是请求头字典"):
        parse_credentials({"accounts": {"u_std": "Bearer xxx"}})


# ------------------------------------------------------------------ 导入落库
def test_import_creates_one_target_with_all_sample_paths(container):
    result = container.catalog.import_catalog(
        "sub1", parse_catalog(_catalog()), {},
    )
    assert result["sample_count"] == 2
    assert result["status"] == "pending"

    target = container.authorizer.get_target(result["target_id"])
    assert target.url == "http://vuln.example.com"
    assert target.scope_paths == ["/search", "/ping"]
    assert target.catalog_batch_id == result["batch_id"]
    assert target.status.value == "pending"

    row = container.catalog.get_import(result["batch_id"])
    assert row["testbed_version"] == "formal-testbed-v1.0.0"
    assert [s["sample_id"] for s in row["samples"]] == ["S001", "S002"]
    assert row["allowed_hosts"] == ["vuln.example.com"]


def test_import_maps_role_tokens_to_identity_a_and_b(container):
    credentials = parse_credentials({"accounts": {
        "u_std": {"Authorization": "Bearer A"},
        "u_mgr": {"Authorization": "Bearer B"},
    }})
    result = container.catalog.import_catalog(
        "sub1", parse_catalog(_catalog()), credentials,
    )
    assert result["identity_a"] is True and result["identity_b"] is True

    target = container.authorizer.get_target(result["target_id"])
    assert target.auth_headers_a == {"Authorization": "Bearer A"}
    assert target.auth_headers_b == {"Authorization": "Bearer B"}
    # 凭据只进目标行，不进批次表——批次表可被审批人整表读出
    row = container.catalog.get_import(result["batch_id"])
    assert not any("Bearer" in json.dumps(a, ensure_ascii=False)
                   for a in row["accounts"])


def test_import_warns_when_auth_samples_have_no_token(container):
    samples = [_sample("S001", "/me", ("id",), auth=True), _sample("S002", "/ping", ())]
    result = container.catalog.import_catalog(
        "sub1", parse_catalog(_catalog(samples=samples)), {},
    )
    assert result["auth_required"] == 1
    assert any("未注入令牌" in w for w in result["warnings"])


def test_reimport_same_origin_points_to_existing_batch(container):
    first = container.catalog.import_catalog("sub1", parse_catalog(_catalog()), {})
    with pytest.raises(AuthorizationError, match=first["batch_id"]):
        container.catalog.import_catalog("sub1", parse_catalog(_catalog()), {})


# ------------------------------------------------------------------ 批次授权
def _imported(container):
    return container.catalog.import_catalog("sub1", parse_catalog(_catalog()), {})


def test_batch_approval_keeps_dual_person_rule(container):
    result = _imported(container)
    # 提交人自己批整批：与单条审批同一条规则，不因为是批量就放过
    with pytest.raises(AuthorizationError, match="不得为同一人"):
        container.catalog.approve_batch("sub1", result["batch_id"], "自己批")


def test_batch_approval_requires_reason(container):
    result = _imported(container)
    with pytest.raises(AuthorizationError, match="必须填写理由"):
        container.catalog.approve_batch("app1", result["batch_id"], "   ")


def test_batch_approval_marks_target_and_records_batch_id(container):
    result = _imported(container)
    out = container.catalog.approve_batch(
        "app1", result["batch_id"], "第三方书面授权与封存回执齐全")
    assert out["sample_count"] == 2
    assert out["covered_samples"] == ["S001", "S002"]

    target = container.authorizer.get_target(result["target_id"])
    assert target.status.value == "approved"
    assert target.expires_at

    row = container.catalog.get_import(result["batch_id"])
    assert row["approved_by"] == "app1"

    approvals = container.db.query(
        "SELECT ref_id, actor, batch_id, reason FROM approvals WHERE kind='target'")
    assert len(approvals) == 1
    assert approvals[0]["batch_id"] == result["batch_id"]
    assert approvals[0]["actor"] == "app1"


def test_batch_approval_is_not_repeatable(container):
    result = _imported(container)
    container.catalog.approve_batch("app1", result["batch_id"], "首次批准")
    with pytest.raises(AuthorizationError, match="已由 app1"):
        container.catalog.approve_batch("sig1", result["batch_id"], "再批一次")


def test_batch_approval_still_requires_private_release(container):
    """回环靶场必须显式放行——批量授权不能顺手把内网门槛绕过去。"""
    data = _catalog(base_url="http://127.0.0.1:19001")
    data["target"]["allowed_hosts"] = ["127.0.0.1"]
    bundle = parse_catalog(data)
    result = container.catalog.import_catalog(
        "sub1", bundle, {}, allow_private=False)
    with pytest.raises(AuthorizationError, match="内网/保留地址"):
        container.catalog.approve_batch(
            "app1", result["batch_id"], "未声明放行", allow_private=True)


# ------------------------------------------------------------------ 扫描面
def test_endpoints_for_filters_samples_and_rejects_unknown_id(container):
    result = _imported(container)
    target = container.authorizer.get_target(result["target_id"])

    all_eps = container.catalog.endpoints_for(target)
    assert [e.url for e in all_eps] == [
        "http://vuln.example.com/search", "http://vuln.example.com/ping"]
    assert all(e.source.startswith(f"catalog:{result['batch_id']}") for e in all_eps)

    one = container.catalog.endpoints_for(target, ["S002"])
    assert [e.url for e in one] == ["http://vuln.example.com/ping"]

    with pytest.raises(AuthorizationError, match="不存在样本"):
        container.catalog.endpoints_for(target, ["S999"])


def test_scan_uses_catalog_sample_instead_of_crawler(container):
    """一次运行只打指定样本：爬虫不得扩展扫描面，也不得越出登记路径。"""
    result = _imported(container)
    container.catalog.approve_batch("app1", result["batch_id"], "清单与授权核对通过")

    site = SemanticSite(
        files={"/search": (200, "<html><p>搜索页</p></html>"),
               "/ping": (200, "<html><p>pong</p></html>")},
        base_url="http://vuln.example.com",
    )
    container.transport = site
    container.gateway.transport = site

    container.pipeline.run_scan(result["target_id"], "sub1", sample_ids=["S002"])

    assert site.requests, "扫描至少应发出探测请求"
    paths = {spec.url.split("vuln.example.com", 1)[1].split("?")[0]
             for spec in site.requests}
    assert paths == {"/ping"}, f"扫描面越出样本 S002：{paths}"

    scan_id = container.scans.list_scans()[0]["id"]
    replay = container.pipeline.replay(scan_id)
    kinds = [e["kind"] for e in replay["timeline"]]
    assert "catalog_scope" in kinds

# ------------------------------------------------------------------ HTTP 接口
def _client(container):
    from fastapi.testclient import TestClient

    from webvuln.web.app import create_app
    return TestClient(create_app(container.settings, container=container))


def _headers(container, username, password):
    user = container.users.verify(username, password)
    token = container.tokens.issue(
        user["username"], user["role"], user.get("token_version", 0))
    return {"Authorization": f"Bearer {token}"}


def test_api_import_and_batch_approve(container):
    client = _client(container)
    sub = _headers(container, "sub1", "subpass1")
    appr = _headers(container, "app1", "apppass1")
    signer = _headers(container, "sig1", "sigpass1")

    resp = client.post("/api/catalog/import", headers=sub, json={
        "catalog": _catalog(), "credentials": None,
        "justification": "", "allow_private": True,
        "source_name": "sample_catalog.json",
    })
    assert resp.status_code == 201, resp.text
    batch = resp.json()

    # 审批人是 approver 角色；signer 不能走这条入口（角色边界不因批量放宽）
    assert client.post(f"/api/catalog/{batch['batch_id']}/approve",
                       headers=signer,
                       json={"reason": "越权尝试"}).status_code == 403

    ok = client.post(f"/api/catalog/{batch['batch_id']}/approve", headers=appr,
                     json={"reason": "书面授权与清单核对通过", "allow_private": True})
    assert ok.status_code == 200, ok.text
    assert ok.json()["sample_count"] == 2

    listing = client.get("/api/catalog", headers=sub).json()
    assert listing[0]["id"] == batch["batch_id"]
    assert listing[0]["approved_by"] == "app1"


def test_api_import_rejects_bad_catalog_with_reason(container):
    client = _client(container)
    sub = _headers(container, "sub1", "subpass1")
    data = _catalog()
    data["sample_count"] = 40
    resp = client.post("/api/catalog/import", headers=sub,
                       json={"catalog": data, "allow_private": True})
    assert resp.status_code == 400
    assert "不一致" in resp.json()["detail"]
