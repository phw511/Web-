"""v1.1.9：SQLi 双形态载荷、IDOR 空参默认对象值、LFI 通用/声明标记与旁路标注。

这组用例钉住三件在第三方清单样本上暴露的问题：
1. 清单导入的参数值全是空串：SQLi 布尔探测要有数值上下文形态且对空串可用，
   IDOR 要把空参按默认对象值 1→2 重建基线，而不是拿空串当原对象；
2. LFI 不再只认系统文件行：声明标记、通用系统/配置特征与 flag 类标记都算证据，
   通用标记必须不在未注入基线中；检测器与两个 LFI 探针共用同一判定；
3. 清单声明的 LFI 标记走旁路标注文件，不动第三方封存的 sample_catalog.json，
   经 targets.lfi_markers → 检测引擎 / `_attack_base` 透传到检测器与探针。
"""
from __future__ import annotations

import json
import sqlite3

import pytest

from webvuln.application.scan_service import _attack_base
from webvuln.attacker.attacks.idor_probe import IDORAccessProbe, IDORReadProbe
from webvuln.attacker.attacks.lfi_probe import (
    LFISensitiveFileProbe, LFITraversalProbe,
)
from webvuln.attacker.attacks.sqli_probe import SQLiBooleanProbe
from webvuln.catalog.importer import (
    CatalogError, parse_catalog, parse_lfi_markers,
)
from webvuln.contracts.verdict import (
    SQLI_FALSE_PAYLOAD, SQLI_NUM_FALSE_PAYLOAD, SQLI_NUM_TRUE_PAYLOAD,
    SQLI_TRUE_PAYLOAD, lfi_content_verdict, sqli_boolean_pairs,
)
from webvuln.db.database import Database
from webvuln.detector.engine import DetectorEngine
from webvuln.detector.idor import (
    IDORDetector, fill_empty_object_params, object_alternative,
)
from webvuln.detector.lfi import LFIDetector
from webvuln.detector.sqli import SQLiDetector
from webvuln.lab.semantic_site import SemanticSite
from webvuln.models.schemas import (
    FindingCandidate, HttpSpec, ResponseSnapshot, TargetRegistration,
    VulnType, now_iso,
)


def _resp(status: int, body: str) -> ResponseSnapshot:
    return ResponseSnapshot(status_code=status, body=body)


def _target(**extra) -> TargetRegistration:
    data = dict(
        id="t1", url="http://t.example.com", submitted_by="sub1",
        submitted_at=now_iso(), status="approved", scope_paths=["/"],
        allow_private=True,
    )
    data.update(extra)
    return TargetRegistration(**data)


def _cand(vuln_type: VulnType, param: str, endpoint: str) -> FindingCandidate:
    return FindingCandidate(
        id="c-" + param, scan_id="s1", target_id="t1", vuln_type=vuln_type,
        endpoint=endpoint, parameter=param, claim="test", detector="test",
        created_at=now_iso(),
    )


class _QueueGateway:
    """按队列返回响应的攻击桩：记录请求，可按需提供第二身份。"""

    def __init__(self, responses, identity_b: bool = False, b_responses=None):
        self.responses = list(responses)
        self.b_responses = list(b_responses or [])
        self.identity_b = identity_b
        self.specs: list[HttpSpec] = []
        self.b_specs: list[HttpSpec] = []

    def send_attack(self, spec: HttpSpec) -> ResponseSnapshot:
        self.specs.append(spec)
        return self.responses.pop(0)

    send = send_attack

    def identity_configured(self, url: str, identity: str) -> bool:
        return identity == "b" and self.identity_b

    def send_attack_as_b(self, spec: HttpSpec) -> ResponseSnapshot:
        self.b_specs.append(spec)
        return self.b_responses.pop(0)


class _FnGateway:
    """按函数求值的探测桩：记录请求，返回由请求参数决定的响应。"""

    def __init__(self, handler):
        self.handler = handler
        self.specs: list[HttpSpec] = []

    def send(self, spec: HttpSpec) -> ResponseSnapshot:
        self.specs.append(spec)
        return self.handler(spec)

    def send_attack(self, spec: HttpSpec) -> ResponseSnapshot:
        return self.send(spec)


class _NumericSqlSite:
    """数值上下文站点：`id` 真的拼进 `WHERE id = {input}`（真 SQLite 求值）。"""

    def __init__(self) -> None:
        self.conn = sqlite3.connect(":memory:")
        self.conn.execute(
            "CREATE TABLE orders(id INTEGER PRIMARY KEY, item TEXT, note TEXT)")
        self.conn.executemany("INSERT INTO orders VALUES(?,?,?)", [
            (1, "keyboard", "n" * 40),
            (2, "mouse", "n" * 120),
            (3, "monitor", "n" * 260),
        ])
        self.specs: list[HttpSpec] = []

    def send(self, spec: HttpSpec) -> ResponseSnapshot:
        self.specs.append(spec)
        raw = spec.params.get("id", "")
        try:
            rows = self.conn.execute(
                f"SELECT id, item, note FROM orders WHERE id = {raw}").fetchall()
        except sqlite3.Error as exc:
            return _resp(500, f"<pre>sqlite3.OperationalError: {exc}</pre>")
        return _resp(200, json.dumps(rows))

    send_attack = send


# ==================================================================== SQLi
def test_sqli_boolean_pairs_prefer_matching_context():
    numeric = (SQLI_NUM_TRUE_PAYLOAD, SQLI_NUM_FALSE_PAYLOAD)
    quoted = (SQLI_TRUE_PAYLOAD, SQLI_FALSE_PAYLOAD)
    assert sqli_boolean_pairs("1") == (numeric, quoted)
    assert sqli_boolean_pairs("42") == (numeric, quoted)
    assert sqli_boolean_pairs("") == (quoted, numeric)      # 清单导入的空参
    assert sqli_boolean_pairs("book") == (quoted, numeric)
    for payload in (*numeric, *quoted):
        assert payload.rstrip().endswith("--")


def test_sqli_numeric_context_empty_param_confirmed_by_detector_and_attack():
    base = HttpSpec(method="GET", url="http://t.example.com/orders/detail",
                    params={"id": ""})
    verdict = SQLiDetector()._boolean_signal(_NumericSqlSite(), base, "id")
    assert verdict.matched is True
    assert "超过阈值" in verdict.reason

    # 同一份响应，攻击函数必须给出同一结论：引号形态 4 次不中、数值形态 4 次命中
    site = _NumericSqlSite()
    result = SQLiBooleanProbe().execute(
        site, _cand(VulnType.SQLI, "id", base.url), base, "d1")
    assert result.matched is True
    assert len(site.specs) == 8
    assert site.specs[-1].params["id"] == SQLI_NUM_FALSE_PAYLOAD


def test_sqli_numeric_context_digit_value_tries_numeric_first_and_stops():
    base = HttpSpec(method="GET", url="http://t.example.com/orders/detail",
                    params={"id": "1"})
    site = _NumericSqlSite()
    assert SQLiDetector()._boolean_signal(site, base, "id").matched is True
    assert len(site.specs) == 4, "数值形态命中即停，不应再发引号形态"


def test_sqli_string_context_empty_param_still_confirmed():
    site = SemanticSite({"q": "sql"})
    base = HttpSpec(url="http://t.example.com/", params={"q": ""})
    assert SQLiDetector()._boolean_signal(site, base, "q").matched is True


# ==================================================================== IDOR
def test_object_alternative_and_fill_empty_default_to_object_1():
    assert object_alternative("") == "1"
    assert object_alternative("   ") == "1"
    assert object_alternative("1") == "2"
    assert object_alternative("7") == "8"
    assert fill_empty_object_params(
        {"id": "", "q": "x", "page": " "}) == {"id": "1", "q": "x", "page": "1"}


def test_idor_empty_param_rebuilds_baseline_from_object_1():
    site = SemanticSite({"id": "object_ref"})
    cands = IDORDetector().detect(
        site, _target(),
        HttpSpec(url=site.base_url, params={"id": ""}), "s1")
    assert len(cands) == 1
    assert "相邻对象(id=2)" in cands[0].claim
    assert cands[0].endpoint_params == {"id": ""}
    # 基线请求已用默认对象值 1 重建，而不是拿空串当"原对象"
    assert site.requests[0].params["id"] == "1"


def test_idor_pairwise_fallback_when_baseline_unavailable():
    """基线 id=1 非 200 时，空参降级为 1 与 2 两个候选互比（至少一方 200）。"""
    base = HttpSpec(url="http://t.example.com/order", params={"id": ""})
    gw = _QueueGateway([
        _resp(404, "no such object"), _resp(404, "no such object"),   # 基线 id=1
        _resp(404, "object 1 missing"), _resp(404, "object 1 missing"),
        _resp(200, "object 2 " * 80), _resp(200, "object 2 " * 80),
    ])
    cands = IDORDetector().detect(gw, _target(), base, "s1")
    assert len(cands) == 1
    assert "对象(id=1)" in cands[0].claim and "对象(id=2)" in cands[0].claim
    assert cands[0].response_status == 200


def test_idor_pairwise_fallback_rejects_both_non_200():
    base = HttpSpec(url="http://t.example.com/order", params={"id": ""})
    gw = _QueueGateway([
        _resp(404, "no such object"), _resp(404, "no such object"),
        _resp(404, "missing"), _resp(404, "missing"),
        _resp(404, "x" * 400), _resp(404, "x" * 400),
    ])
    assert IDORDetector().detect(gw, _target(), base, "s1") == []


def test_idor_non_empty_param_keeps_old_baseline_rule():
    base = HttpSpec(url="http://t.example.com/order", params={"id": "9"})
    gw = _QueueGateway([
        _resp(404, "no such object"), _resp(404, "no such object")])
    assert IDORDetector().detect(gw, _target(), base, "s1") == []
    assert len(gw.specs) == 2, "非空参数基线非 200 直接放弃，不做互比降级"


def test_idor_read_probe_normalizes_empty_param_to_1_vs_2():
    base = HttpSpec(url="http://t.example.com/order", params={"id": ""})
    gw = _QueueGateway([
        _resp(200, "A" * 40), _resp(200, "B" * 400),
        _resp(200, "A" * 40), _resp(200, "B" * 400),
    ])
    result = IDORReadProbe().execute(
        gw, _cand(VulnType.IDOR, "id", base.url), base, "d1")
    assert result.matched is False and result.suspected is True
    assert [s.params["id"] for s in gw.specs] == ["1", "2", "1", "2"]


def test_idor_access_probe_uses_default_object_value_for_empty_param():
    base = HttpSpec(url="http://t.example.com/order", params={"id": ""})
    gw = _QueueGateway(
        [_resp(200, "secret")], identity_b=True,
        b_responses=[_resp(200, "secret"), _resp(200, "secret")])
    result = IDORAccessProbe().execute(
        gw, _cand(VulnType.IDOR, "id", base.url), base, "d1")
    assert result.matched is True
    assert [s.params["id"] for s in gw.specs] == ["1"]
    assert [s.params["id"] for s in gw.b_specs] == ["1", "1"]


# ===================================================================== LFI
def test_lfi_verdict_declared_marker_and_generic_indicator():
    declared = lfi_content_verdict(
        "<p>wvlfi-ok-7c1</p>", "../../x", ["WVLFI-OK-7c1"])
    assert declared.matched and declared.kind == "declared"
    assert declared.marker == "WVLFI-OK-7c1"

    indicator = lfi_content_verdict(
        "<pre>root:x:0:0:root:/root:/bin/bash</pre>", "../../etc/passwd")
    assert indicator.matched and indicator.kind == "indicator"


def test_lfi_generic_flag_requires_baseline_exclusion():
    body = "<pre>secret FLAG{pr4ct1ce_lfi_99}</pre>"
    pending = lfi_content_verdict(body, "../../etc/passwd")
    assert pending.matched is False and pending.needs_baseline is True
    assert pending.marker == "FLAG{pr4ct1ce_lfi_99}"

    fresh = lfi_content_verdict(
        body, "../../etc/passwd", baseline_body="<html>home</html>")
    assert fresh.matched is True and fresh.kind == "generic"
    assert fresh.marker == "FLAG{pr4ct1ce_lfi_99}"

    same = lfi_content_verdict(body, "../../etc/passwd", baseline_body=body)
    assert same.matched is False


def test_lfi_flag_echoed_in_payload_is_not_evidence():
    payload = "../../flag{echoed_only}/x"
    verdict = lfi_content_verdict(
        f"<p>{payload}</p>", payload, baseline_body="<html>home</html>")
    assert verdict.matched is False


def _flag_handler(spec: HttpSpec) -> ResponseSnapshot:
    page = spec.params.get("page", "")
    if "../" in page or "etc" in page:
        return _resp(200, "<pre>secret FLAG{pr4ct1ce_lfi_99}</pre>")
    return _resp(200, "<html>welcome home</html>")


def test_lfi_detector_hits_flag_marker_with_baseline_check():
    gw = _FnGateway(_flag_handler)
    base = HttpSpec(url="http://t.example.com/page", params={"page": "home"})
    cands = LFIDetector().detect(gw, _target(), base, "s1")
    assert len(cands) == 1
    assert cands[0].detector == "lfi_traversal_v2"
    assert "标记类返回" in cands[0].claim
    assert len(gw.specs) == 2
    assert gw.specs[1].params["page"] == "home", "第二次应是未注入基线请求"
    assert cands[0].endpoint_params == {"page": "home"}


def test_lfi_detector_rejects_flag_marker_already_in_baseline():
    gw = _FnGateway(
        lambda spec: _resp(200, "<html>demo FLAG{marketing_demo}</html>"))
    base = HttpSpec(url="http://t.example.com/page", params={"page": "home"})
    assert LFIDetector().detect(gw, _target(), base, "s1") == []
    assert len(gw.specs) == 5, "4 个穿越变体 + 1 次基线（只取一次）"


def test_lfi_detector_declared_marker_takes_effect_without_baseline():
    def handler(spec: HttpSpec) -> ResponseSnapshot:
        page = spec.params.get("page", "")
        if "etc/passwd" in page:
            return _resp(200, "<pre>WVLFI-OK-7c1</pre>")
        return _resp(200, "<html>welcome</html>")

    gw = _FnGateway(handler)
    base = HttpSpec(url="http://t.example.com/page", params={"page": ""})
    cands = LFIDetector().detect(
        gw, _target(lfi_markers=["WVLFI-OK-7c1"]), base, "s1")
    assert len(cands) == 1
    assert "清单声明标记「WVLFI-OK-7c1」" in cands[0].claim
    assert len(gw.specs) == 1


def test_lfi_traversal_probe_uses_declared_markers_from_base_metadata():
    base = HttpSpec(url="http://t.example.com/page", params={"page": "home"},
                    lfi_markers=("WVLFI-OK-7c1",))
    gw = _QueueGateway([_resp(200, "<pre>WVLFI-OK-7c1</pre>")])
    result = LFITraversalProbe().execute(
        gw, _cand(VulnType.LFI, "page", base.url), base, "d1")
    assert result.matched is True
    assert len(gw.specs) == 1


def test_lfi_traversal_probe_flag_marker_needs_clean_baseline():
    base = HttpSpec(url="http://t.example.com/page", params={"page": "home"})
    cand = _cand(VulnType.LFI, "page", base.url)

    ok = _QueueGateway([
        _resp(200, "secret FLAG{pr4ct1ce_lfi_99}"),
        _resp(200, "<html>home</html>"),
    ])
    res_ok = LFITraversalProbe().execute(ok, cand, base, "d1")
    assert res_ok.matched is True
    assert len(ok.specs) == 2 and ok.specs[1].params["page"] == "home"

    bad = _QueueGateway([
        _resp(200, "demo FLAG{marketing_demo}"),
        _resp(200, "demo FLAG{marketing_demo}"),
    ])
    res_bad = LFITraversalProbe().execute(bad, cand, base, "d2")
    assert res_bad.matched is False


def test_lfi_sensitive_file_probe_shares_generic_marker_verdict():
    base = HttpSpec(url="http://t.example.com/page", params={"page": "home"})
    gw = _QueueGateway([
        _resp(200, "<pre>FLAG{shadow_style_marker}</pre>"),
        _resp(200, "<html>home</html>"),
    ])
    result = LFISensitiveFileProbe().execute(
        gw, _cand(VulnType.LFI, "page", base.url), base, "d1")
    assert result.matched is True


def test_target_lfi_markers_reach_detector_specs_and_attack_base():
    gw = _FnGateway(lambda spec: _resp(200, "<html>nothing</html>"))
    target = _target(lfi_markers=["WVLFI-OK-7c1"])
    DetectorEngine(gw, [LFIDetector()]).run(target, "s1")
    assert gw.specs
    assert all(spec.lfi_markers == ("WVLFI-OK-7c1",) for spec in gw.specs)

    base = _attack_base(
        target, _cand(VulnType.LFI, "page", "http://t.example.com/page"))
    assert base.lfi_markers == ("WVLFI-OK-7c1",)


# ============================================================= 旁路标注与迁移
def _catalog(samples=None) -> dict:
    samples = samples if samples is not None else [
        {"sample_id": "PRAC-001", "method": "GET",
         "path": "/api/prac/orders/detail", "params": ["id"],
         "requires_auth": True, "account_role": "user_std",
         "request_template": "GET /api/prac/orders/detail?id=",
         "input_description": "订单详情"},
        {"sample_id": "PRAC-003", "method": "GET",
         "path": "/api/prac/files", "params": ["name"],
         "requires_auth": False, "account_role": None,
         "request_template": "GET /api/prac/files?name=",
         "input_description": "文件读取"},
    ]
    return {
        "testbed_version": "formal-testbed-v1.0.0", "rules_version": "v3.0",
        "mode": "practice", "sample_count": len(samples),
        "target": {"base_url": "http://vuln.example.com",
                   "allowed_hosts": ["vuln.example.com"]},
        "accounts_summary": [], "samples": samples,
    }


def test_parse_lfi_markers_and_reject_bad_or_unknown():
    mapping = parse_lfi_markers({"samples": {"PRAC-003": ["WVLFI-OK-7c1"]}})
    assert mapping == {"PRAC-003": ["WVLFI-OK-7c1"]}
    assert parse_lfi_markers({"PRAC-003": "WVLFI-OK-7c1"}) == mapping
    with pytest.raises(CatalogError):
        parse_lfi_markers({"samples": {"PRAC-003": []}})
    with pytest.raises(CatalogError):
        parse_lfi_markers({"samples": {"PRAC-003": 123}})
    with pytest.raises(CatalogError, match="不存在的样本"):
        parse_catalog(_catalog()).with_lfi_markers({"PRAC-999": ["X"]})


def test_import_with_sidecar_markers_persists_on_target(container):
    bundle = parse_catalog(_catalog()).with_lfi_markers(
        {"PRAC-003": ["WVLFI-OK-7c1"]})
    result = container.catalog.import_catalog("sub1", bundle, {})
    assert result["lfi_markers"] == ["WVLFI-OK-7c1"]

    target = container.authorizer.get_target(result["target_id"])
    assert target.lfi_markers == ["WVLFI-OK-7c1"]

    row = container.catalog.get_import(result["batch_id"])
    by_sample = {s["sample_id"]: s["lfi_markers"] for s in row["samples"]}
    assert by_sample == {"PRAC-001": [], "PRAC-003": ["WVLFI-OK-7c1"]}


def test_manifest_sample_lfi_markers_field_is_accepted(container):
    data = _catalog()
    data["samples"][1]["lfi_markers"] = ["WVLFI-OK-7c1"]
    result = container.catalog.import_catalog(
        "sub1", parse_catalog(data), {})
    assert result["lfi_markers"] == ["WVLFI-OK-7c1"]


def test_api_import_accepts_lfi_markers_sidecar(container):
    from fastapi.testclient import TestClient

    from webvuln.web.app import create_app

    client = TestClient(create_app(container.settings, container=container))
    user = container.users.verify("sub1", "subpass1")
    token = container.tokens.issue(
        user["username"], user["role"], user.get("token_version", 0))
    resp = client.post(
        "/api/catalog/import",
        headers={"Authorization": f"Bearer {token}"},
        json={"catalog": _catalog(), "allow_private": True,
              "lfi_markers": {"samples": {"PRAC-003": ["WVLFI-OK-7c1"]}}},
    )
    assert resp.status_code == 201, resp.text
    assert resp.json()["lfi_markers"] == ["WVLFI-OK-7c1"]


def test_v7_database_upgrades_with_lfi_markers_column(tmp_path):
    path = str(tmp_path / "v7.db")
    conn = sqlite3.connect(path)
    conn.executescript(
        "CREATE TABLE targets(id TEXT PRIMARY KEY, url TEXT);"
        "INSERT INTO targets VALUES('t1','http://x');"
        "PRAGMA user_version=7;")
    conn.commit()
    conn.close()

    db = Database(path)
    cols = {r["name"] for r in db.query("PRAGMA table_info(targets)")}
    assert "lfi_markers" in cols
    assert db.one("SELECT lfi_markers FROM targets WHERE id='t1'")["lfi_markers"] == "[]"
