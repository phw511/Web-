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
    CatalogError, extract_id_hints, parse_catalog, parse_lfi_markers,
)
from webvuln.contracts.verdict import (
    SQLI_FALSE_PAYLOAD, SQLI_NUM_FALSE_PAYLOAD, SQLI_NUM_TRUE_PAYLOAD,
    SQLI_QUOTED_NUM_FALSE_PAYLOAD, SQLI_QUOTED_NUM_TRUE_PAYLOAD,
    SQLI_TRUE_PAYLOAD, SQLI_UNION_PAYLOAD, lfi_content_verdict,
    sqli_boolean_pairs,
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
    quoted_num = (SQLI_QUOTED_NUM_TRUE_PAYLOAD, SQLI_QUOTED_NUM_FALSE_PAYLOAD)
    assert sqli_boolean_pairs("1") == (numeric, quoted, quoted_num)
    assert sqli_boolean_pairs("42") == (numeric, quoted, quoted_num)
    assert sqli_boolean_pairs("") == (quoted, quoted_num, numeric)  # 清单空参
    assert sqli_boolean_pairs("book") == (quoted, quoted_num)
    for payload in (*numeric, *quoted, *quoted_num):
        assert payload.rstrip().endswith("--")
    # v1.1.10：引号形态改成 OR 语境，并补前导单引号+数值形态
    assert "' OR '1'='1' -- " == SQLI_TRUE_PAYLOAD
    assert "' OR '1'='2' -- " == SQLI_FALSE_PAYLOAD
    assert "' OR 1=1 -- " == SQLI_QUOTED_NUM_TRUE_PAYLOAD
    assert "' OR 1=2 -- " == SQLI_QUOTED_NUM_FALSE_PAYLOAD


def test_sqli_numeric_context_empty_param_confirmed_by_detector_and_attack():
    base = HttpSpec(method="GET", url="http://t.example.com/orders/detail",
                    params={"id": ""})
    verdict = SQLiDetector()._boolean_signal(_NumericSqlSite(), base, "id")
    assert verdict.matched is True
    assert "超过阈值" in verdict.reason

    # 同一份响应，攻击函数必须给出同一结论：两种引号形态（共 8 次）不中，
    # 纯数值形态 4 次命中；全部不中才会额外发 UNION 回显复核。
    site = _NumericSqlSite()
    result = SQLiBooleanProbe().execute(
        site, _cand(VulnType.SQLI, "id", base.url), base, "d1")
    assert result.matched is True
    assert len(site.specs) == 12
    assert site.specs[0].params["id"] == SQLI_TRUE_PAYLOAD
    assert site.specs[4].params["id"] == SQLI_QUOTED_NUM_TRUE_PAYLOAD
    assert site.specs[-1].params["id"] == SQLI_NUM_FALSE_PAYLOAD


def test_sqli_numeric_context_digit_value_tries_numeric_first_and_stops():
    base = HttpSpec(method="GET", url="http://t.example.com/orders/detail",
                    params={"id": "1"})
    site = _NumericSqlSite()
    assert SQLiDetector()._boolean_signal(site, base, "id").matched is True
    assert len(site.specs) == 4, "数值形态命中即停，不应再发引号形态"


def test_sqli_string_context_or_payload_confirmed():
    # OR 恒真返回全量（8 行）、恒假回落到原始匹配（4 行），差分足够判定。
    site = SemanticSite({"q": "sql"})
    base = HttpSpec(url="http://t.example.com/", params={"q": "book"})
    assert SQLiDetector()._boolean_signal(site, base, "q").matched is True
    assert site.requests[0].params["q"] == "book" + SQLI_TRUE_PAYLOAD


def _union_only_handler(spec: HttpSpec) -> ResponseSnapshot:
    value = spec.params.get("q", "")
    if SQLI_UNION_PAYLOAD in value:
        return _resp(200, "injected rows " * 120)
    return _resp(200, "plain result page")


def test_sqli_detector_records_union_payload_and_probe_replays_it():
    gw = _FnGateway(_union_only_handler)
    base = HttpSpec(url="http://t.example.com/search", params={"q": ""})
    cands = SQLiDetector().detect(gw, _target(), base, "s1")
    assert len(cands) == 1
    assert cands[0].matched_payload == SQLI_UNION_PAYLOAD
    assert "联合型信号" in cands[0].claim

    probe_gw = _FnGateway(_union_only_handler)
    result = SQLiBooleanProbe().execute(probe_gw, cands[0], base, "d1")
    assert result.matched is True
    assert len(probe_gw.specs) == 16          # 12 次布尔 + 4 次回显复核
    assert probe_gw.specs[12].params["q"] == SQLI_UNION_PAYLOAD
    assert "回显复核" in result.response_excerpt


def test_sqli_probe_falls_back_to_standard_union_when_candidate_has_no_record():
    gw = _FnGateway(_union_only_handler)
    base = HttpSpec(url="http://t.example.com/search", params={"q": ""})
    cand = _cand(VulnType.SQLI, "q", base.url)     # 旧候选没有 matched_payload
    result = SQLiBooleanProbe().execute(gw, cand, base, "d1")
    assert result.matched is True
    assert len(gw.specs) == 16
    assert gw.specs[12].params["q"] == SQLI_UNION_PAYLOAD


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
        _resp(200, "object 2 " * 80), _resp(200, "object 2 " * 80),   # id=2
    ])
    cands = IDORDetector().detect(gw, _target(), base, "s1")
    assert len(cands) == 1
    assert "对象(id=1)" in cands[0].claim and "对象(id=2)" in cands[0].claim
    assert cands[0].response_status == 200
    assert cands[0].object_ids == ["1", "2"]


def test_idor_pairwise_fallback_rejects_both_non_200():
    base = HttpSpec(url="http://t.example.com/order", params={"id": ""})
    gw = _FnGateway(lambda spec: _resp(404, "x" * 400))
    assert IDORDetector().detect(gw, _target(), base, "s1") == []
    # 基线 1（2 次）+ 2（2 次）+ 扩大探测 3/4/5（各 2 次）
    assert len(gw.specs) == 10
    assert [s.params["id"] for s in gw.specs[4:]] == ["3", "3", "4", "4", "5", "5"]


def _id_object_handler(spec: HttpSpec) -> ResponseSnapshot:
    ident = spec.params.get("id", "")
    if ident == "4":
        return _resp(200, "object 4 " * 40)
    if ident == "5":
        return _resp(200, "object 5 " * 90)
    return _resp(404, "not found")


def test_idor_empty_param_discovers_observed_200_ids_3_to_5():
    base = HttpSpec(url="http://t.example.com/order", params={"id": ""})
    gw = _FnGateway(_id_object_handler)
    cands = IDORDetector().detect(gw, _target(), base, "s1")
    assert len(cands) == 1
    assert cands[0].object_ids == ["4", "5"]
    assert "对象(id=4)" in cands[0].claim and "对象(id=5)" in cands[0].claim
    # 1、2、3 均非 200；找到 4、5 两个 200 后停止，不再继续无谓探测
    assert [s.params["id"] for s in gw.specs] == [
        "1", "1", "2", "2", "3", "3", "4", "4", "5", "5"]

    # 审批后的两个探针都使用检测阶段观察到的编号，而不是从 1 猜起
    read_gw = _FnGateway(_id_object_handler)
    res = IDORReadProbe().execute(read_gw, cands[0], base, "d1")
    assert res.matched is False and res.suspected is True
    assert [s.params["id"] for s in read_gw.specs] == ["4", "5", "4", "5"]

    access_gw = _QueueGateway(
        [_resp(200, "object 4 " * 40)], identity_b=True,
        b_responses=[_resp(200, "object 4 " * 40), _resp(200, "object 4 " * 40)])
    access = IDORAccessProbe().execute(access_gw, cands[0], base, "d2")
    assert access.matched is True
    assert [s.params["id"] for s in access_gw.specs] == ["4"]
    assert [s.params["id"] for s in access_gw.b_specs] == ["4", "4"]


def test_idor_empty_param_uses_catalog_id_hints_when_1_to_5_missing():
    def handler(spec: HttpSpec) -> ResponseSnapshot:
        ident = spec.params.get("id", "")
        if ident == "1001":
            return _resp(200, "order 1001 " * 30)
        if ident == "1002":
            return _resp(200, "order 1002 " * 80)
        return _resp(404, "not found")

    base = HttpSpec(url="http://t.example.com/order", params={"id": ""},
                    id_hints=("1001", "1002"))
    gw = _FnGateway(handler)
    cands = IDORDetector().detect(gw, _target(), base, "s1")
    assert len(cands) == 1
    assert cands[0].object_ids == ["1001", "1002"]
    assert "对象(id=1001)" in cands[0].claim
    assert [s.params["id"] for s in gw.specs[-4:]] == [
        "1001", "1001", "1002", "1002"]


def test_idor_anchor_1_ok_but_2_missing_discovers_next_200_object():
    def handler(spec: HttpSpec) -> ResponseSnapshot:
        ident = spec.params.get("id", "")
        if ident == "1":
            return _resp(200, "object 1 " * 100)
        if ident == "5":
            return _resp(200, "object 5 " * 20)
        return _resp(404, "not found")

    base = HttpSpec(url="http://t.example.com/order", params={"id": ""})
    gw = _FnGateway(handler)
    cands = IDORDetector().detect(gw, _target(), base, "s1")
    assert len(cands) == 1
    assert cands[0].object_ids == ["1", "5"]
    assert "对象(id=1)" in cands[0].claim and "对象(id=5)" in cands[0].claim


def test_extract_id_hints_handles_ranges_and_ignores_version_numbers():
    assert extract_id_hints("订单编号 1001-1003", "GET /api/v1/orders?id=2001") == [
        "1001", "1002", "1003", "2001"]
    assert extract_id_hints("接口 /api/v2/items，编号 3001、3002") == ["3001", "3002"]
    assert extract_id_hints("") == []
    assert len(extract_id_hints("1 2 3 4 5 6 7 8 9")) == 5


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


def test_lfi_restricted_key_value_needs_clean_baseline():
    body = "<pre>key=[pr4ct1ce-secret-42]</pre>"
    pending = lfi_content_verdict(body, "../../etc/passwd")
    assert pending.matched is False and pending.needs_baseline is True
    assert pending.marker == "key=[pr4ct1ce-secret-42]"
    assert pending.kind == "restricted"

    fresh = lfi_content_verdict(
        body, "../../etc/passwd", baseline_body="<html>home</html>")
    assert fresh.matched is True and fresh.kind == "restricted"
    assert "受限正文形态" in fresh.reason

    same = lfi_content_verdict(body, "../../etc/passwd", baseline_body=body)
    assert same.matched is False


def test_lfi_detector_and_probe_hit_key_value_with_baseline():
    def handler(spec: HttpSpec) -> ResponseSnapshot:
        page = spec.params.get("page", "")
        if "../" in page or "etc" in page:
            return _resp(200, "<pre>key=[pr4ct1ce-secret-42]</pre>")
        return _resp(200, "<html>welcome home</html>")

    gw = _FnGateway(handler)
    base = HttpSpec(url="http://t.example.com/page", params={"page": "home"})
    cands = LFIDetector().detect(gw, _target(), base, "s1")
    assert len(cands) == 1
    assert "受限正文形态" in cands[0].claim
    assert len(gw.specs) == 2 and gw.specs[1].params["page"] == "home"

    probe_gw = _QueueGateway([
        _resp(200, "<pre>key=[pr4ct1ce-secret-42]</pre>"),
        _resp(200, "<html>welcome home</html>"),
    ])
    result = LFITraversalProbe().execute(probe_gw, cands[0], base, "d1")
    assert result.matched is True
    assert len(probe_gw.specs) == 2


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


# ================================================ v1.1.10：提示、迁移与持久化
def test_import_without_lfi_markers_warns_about_third_party_annotation(container):
    result = container.catalog.import_catalog(
        "sub1", parse_catalog(_catalog()), {})
    assert any("lfi_markers" in w and "第三方" in w for w in result["warnings"])


def test_import_with_markers_does_not_emit_missing_marker_warning(container):
    bundle = parse_catalog(_catalog()).with_lfi_markers(
        {"PRAC-003": ["WVLFI-OK-7c1"]})
    result = container.catalog.import_catalog("sub1", bundle, {})
    assert not any("未提供 LFI 成功标记" in w for w in result["warnings"])


def test_catalog_endpoints_carry_id_hints_from_description(container):
    data = _catalog()
    data["samples"][0]["input_description"] = "订单编号 4001-4002"
    result = container.catalog.import_catalog("sub1", parse_catalog(data), {})
    target = container.authorizer.get_target(result["target_id"])
    endpoints = container.catalog.endpoints_for(target)
    by_source = {e.source.split(":")[-1]: e for e in endpoints}
    assert by_source["PRAC-001"].id_hints == ("4001", "4002")
    assert by_source["PRAC-003"].id_hints == ()


def test_candidate_new_evidence_fields_persist(container):
    cand = _cand(VulnType.SQLI, "q", "http://t.example.com/search").model_copy(
        update={"matched_payload": SQLI_UNION_PAYLOAD, "object_ids": ["4", "5"]})
    container.scans.add_candidate(cand)
    row = container.scans.get_candidate(cand.id)
    assert row["matched_payload"] == SQLI_UNION_PAYLOAD
    assert row["object_ids"] == ["4", "5"]


def test_v8_database_upgrades_with_candidate_evidence_columns(tmp_path):
    path = str(tmp_path / "v8.db")
    conn = sqlite3.connect(path)
    conn.executescript(
        "CREATE TABLE candidates(id TEXT PRIMARY KEY, created_at TEXT NOT NULL);"
        "INSERT INTO candidates VALUES('c1','2026-01-01');"
        "PRAGMA user_version=8;")
    conn.commit()
    conn.close()

    db = Database(path)
    cols = {r["name"] for r in db.query("PRAGMA table_info(candidates)")}
    assert {"matched_payload", "object_ids"} <= cols
    row = db.one("SELECT matched_payload, object_ids FROM candidates WHERE id='c1'")
    assert row["matched_payload"] == "" and row["object_ids"] == "[]"
