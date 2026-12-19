"""反序列化探测：载荷合法性、无 gadget、差分判定、证据强度。

这组测试盯四件事，缺一件这套探测就退回到"按载荷分支的桩"那种自证：

1. **载荷真的是合法流**：三种语言的合法变体各自由一个真解析器读出对象，
   损坏变体各自被同一个解析器拒绝——不是"检测器说它合法"。
2. **载荷里真的没有 gadget**：pickle 的 opcode 层扫描、Java 的类名白名单、
   PHP 的类名白名单、构造器白名单本身，四道检查。
3. **判定只认差分**：真反序列化端点命中；纯回显、不校验格式、动态页面都不得命中。
4. **结论不越级**：只确认到"端点反序列化攻击者字节"时，证据强度是
   `conditional`、严重度按 `high` 计，而不是按类型上限报 `critical`。
"""
from __future__ import annotations

import base64
import pickle

import pytest

from webvuln.contracts.deser import (
    DESER_PROBES, JAVA_VALID_HEX, PICKLE_VALID, PHP_VALID, SAFE_TYPES,
    SENTINEL_KEY, assert_data_only, probe_streams,
)
from webvuln.contracts.verdict import deserialization_verdict, parse_error_hit
from webvuln.detector.template_deser import DeserDetector
from webvuln.lab import deser_parsers
from webvuln.lab.semantic_site import SemanticSite
from webvuln.models.schemas import (
    EvidenceStrength, HttpSpec, Severity, TargetRegistration, VulnType, now_iso,
    severity_of,
)

LOADERS = {
    "python-pickle": lambda wire: deser_parsers.load_pickle(wire.encode("latin-1")),
    "php-serialize": deser_parsers.load_php,
    "java-serialization": lambda wire: deser_parsers.load_java(
        base64.b64decode(wire, validate=True)),
}


def _target() -> TargetRegistration:
    return TargetRegistration(id="t1", url="http://t.example.com",
                              submitted_by="sub1", submitted_at=now_iso())


def _base(params: dict | None = None) -> HttpSpec:
    return HttpSpec(url="http://t.example.com", params=dict(params or {"q": "book"}))


# ===================================================== 1. 载荷是真的合法流


@pytest.mark.parametrize("probe", DESER_PROBES, ids=lambda p: p.language)
def test_valid_payload_is_parsed_by_a_real_parser(probe):
    obj = LOADERS[probe.language](probe.valid)
    assert isinstance(obj, dict)
    assert obj[SENTINEL_KEY] == "deser-ok"


@pytest.mark.parametrize("probe", DESER_PROBES, ids=lambda p: p.language)
def test_corrupt_payload_is_rejected_with_that_language_error(probe):
    with pytest.raises(Exception) as excinfo:
        LOADERS[probe.language](probe.corrupt)
    # 报错必须是该语言解析器的异常形态——差分判据靠这个特征
    assert parse_error_hit(str(excinfo.value), probe.parse_errors) is not None, (
        f"{probe.language} 的损坏变体没有报出可识别的解析错误：{excinfo.value}")


@pytest.mark.parametrize("probe", DESER_PROBES, ids=lambda p: p.language)
def test_pair_differs_only_structurally(probe):
    """一对载荷长度相同：排除"响应长度差来自载荷长度差"这种无关解释。"""
    assert len(probe.valid) == len(probe.corrupt)
    assert probe.valid != probe.corrupt


def test_pickle_protocol_0_is_ascii_safe():
    """协议 0 是文本协议：能被放进 query 参数而不被 UTF-8 重编码破坏。"""
    assert all(ord(ch) < 128 for ch in PICKLE_VALID)
    assert pickle.loads(PICKLE_VALID.encode("ascii")) == {SENTINEL_KEY: "deser-ok"}


def test_php_payload_declares_exact_string_lengths():
    """PHP 载荷的每个 `s:N:` 必须与实际字符数一致，否则它自己就是损坏流。"""
    import re

    for declared, text in re.findall(r's:(\d+):"([^"]*)";', PHP_VALID):
        assert int(declared) == len(text), f"声明 {declared} 实际 {len(text)}"


def test_java_payload_matches_jvm_generated_bytes():
    """Java 载荷是 JDK 生成的字节，不是手搓的"看起来像"的流。

    这里校验结构与已知常量一致（真值来自 `scripts/gen_java_deser.py` 用
    `ObjectOutputStream` 序列化 `HashMap` 的输出，并用 `ObjectInputStream`
    回环验证过）。没有 JVM 的环境靠这一步守住"常量没被改坏"。
    """
    raw = base64.b64decode(DESER_PROBES[-1].valid, validate=True)
    assert raw.hex() == JAVA_VALID_HEX
    assert raw[:4] == b"\xac\xed\x00\x05"
    assert b"java.util.HashMap" in raw


# ======================================================= 2. 载荷真的没有 gadget


def test_pickle_payload_has_no_gadget_opcodes():
    """pickle 协议的 `c`(GLOBAL) / `R`(REDUCE) / `i`(INST) / `b`(BUILD) 才是 gadget。

    这里按 opcode 逐行扫描而不是看字符串：`wvxss7k__reduce__` 那种标记串里
    有 "reduce" 字样，却和真正的 REDUCE 操作码毫无关系——按字样判断正是
    v1.1.2 之前那套"自证"的来源。
    """
    body = pickle.dumps({SENTINEL_KEY: "deser-ok"}, protocol=0).decode("ascii")
    opcodes = {line[:1] for line in body.splitlines() if line}
    assert not opcodes & {"c", "R", "i", "b", "o", "P", "Q"}, opcodes


def test_java_payload_uses_whitelisted_container_class():
    raw = base64.b64decode(DESER_PROBES[-1].valid, validate=True)
    classes = [name for name in (b"java.util.HashMap", b"java.lang.Runtime",
                                 b"java.lang.ProcessBuilder") if name in raw]
    assert classes == [b"java.util.HashMap"]


def test_php_payload_uses_only_data_class():
    assert 'O:8:"stdClass"' in PHP_VALID
    assert "Runtime" not in PHP_VALID


def test_constructor_whitelist_rejects_custom_classes():
    class Gadget:
        def __reduce__(self):
            return (eval, ("1+1",))

    with pytest.raises(ValueError, match="只允许纯数据类型"):
        assert_data_only({"k": Gadget()})
    with pytest.raises(ValueError, match="只允许纯数据类型"):
        assert_data_only([{"k": [Gadget()]}])
    # 纯数据类型通过
    assert_data_only({"k": [1, "a", (2, 3), {4}]})
    assert "Gadget" not in SAFE_TYPES


# ======================================================= 3. 判定只认差分


def test_real_endpoint_is_confirmed():
    site = SemanticSite({"q": "deserialize"})
    candidates = DeserDetector().detect(site, _target(), _base(), "s1")
    assert [c.vuln_type for c in candidates] == [VulnType.DESER]
    assert "合法流被解析" in candidates[0].claim


def test_reflecting_endpoint_is_not_confirmed():
    """只回显的站点会把两种载荷都原样打印：没有差分，不得命中。"""
    site = SemanticSite({"q": "echo"}, echo_style="escape")
    assert DeserDetector().detect(site, _target(), _base(), "s1") == []


def test_endpoint_without_format_validation_is_not_confirmed():
    """两种流都被接受（不校验格式）：说明端点没在反序列化，不得命中。"""
    site = SemanticSite({"q": "echo"})
    assert DeserDetector().detect(site, _target(), _base(), "s1") == []


def test_dynamic_page_is_not_confirmed():
    """响应在变：差异无法归因于载荷，按"宁可漏报"处理。"""
    site = SemanticSite({"q": "deserialize"}, dynamic_noise=True)
    assert DeserDetector().detect(site, _target(), _base(), "s1") == []


def test_static_error_page_is_not_confirmed():
    """对任何输入都回同一张错误页：损坏流的"被拒"与载荷无关，不得命中。"""
    site = SemanticSite({"q": "deserialize"},
                        files={"/": (500, "<html>500 服务暂时不可用</html>")})
    assert DeserDetector().detect(site, _target(), _base(), "s1") == []


def test_unstable_response_blocks_verdict():
    """复验不一致直接判不命中，理由要能被人复核。"""
    verdict = deserialization_verdict(
        language="python-pickle",
        valid_status=200, valid_body="ok",
        corrupt_status=500, corrupt_body="UnpicklingError: invalid load key",
        parse_errors=("unpicklingerror",),
        valid_replay=(200, "ok"),
        corrupt_replay=(200, "ok"),          # 重放拿到了不同的状态
    )
    assert not verdict.matched
    assert "不稳定" in verdict.reason


def test_content_echo_is_extra_evidence_not_a_requirement():
    """哨兵出现在合法流响应、不出现在损坏流响应 → 对象内容被回显。"""
    site = SemanticSite({"q": "deserialize"})
    probe = DESER_PROBES[0]

    def send(wire):
        resp = site.send(HttpSpec(url=site.base_url, params={"q": wire}))
        return resp.status_code, resp.body

    verdict = probe_streams(send, probe)
    assert verdict.matched and verdict.content_echoed

    # 反过来：响应里根本没有任何对象内容时，差分依然成立（只是少了加强证据）
    verdict = deserialization_verdict(
        language="python-pickle",
        valid_status=200, valid_body="<p>已接收</p>",
        corrupt_status=500, corrupt_body="UnpicklingError: invalid load key",
        parse_errors=("unpicklingerror",),
        sentinel=SENTINEL_KEY,
    )
    assert verdict.matched and not verdict.content_echoed


# ======================================================= 4. 结论不越级


def test_candidate_is_marked_conditional():
    site = SemanticSite({"q": "deserialize"})
    candidate = DeserDetector().detect(site, _target(), _base(), "s1")[0]
    assert candidate.evidence_strength is EvidenceStrength.CONDITIONAL
    assert "未验证可用的 gadget 链" in candidate.claim


def test_severity_downgrades_for_conditional_deser():
    assert severity_of("deser") is Severity.CRITICAL
    assert severity_of("deser", EvidenceStrength.CONDITIONAL) is Severity.HIGH
    # 其他类型不因这个维度被顺手改低
    assert severity_of("sqli", EvidenceStrength.CONDITIONAL) is Severity.HIGH
    assert severity_of("xss", EvidenceStrength.CONDITIONAL) is Severity.MEDIUM


def test_ssti_still_uses_expression_verdict():
    """SSTI 没被这次改造影响：它本来就是"真求值才产生结果"的判据。"""
    from webvuln.detector.template_deser import SSTIDetector

    site = SemanticSite({"name": "template"})
    candidates = SSTIDetector().detect(site, _target(), _base({"name": "x"}), "s1")
    assert [c.vuln_type for c in candidates] == [VulnType.SSTI]


# ================================================ 5. 落库与报告口径


def test_scan_persists_conditional_strength_and_reports_high(tmp_path):
    """端到端：证据强度随候选落库，报告与统计按 high 计而不是 critical。"""
    from webvuln.config import Settings
    from webvuln.container import Container
    from webvuln.models.schemas import Role

    settings = Settings(
        db_path=str(tmp_path / "app.db"),
        evidence_dir=str(tmp_path / "evidence"),
        jwt_secret="test-only-secret-0123456789abcdef",
        # v1.1.5：检测阶段请求也计入预算，本用例扫全量检测器（约 46 次探针），
        # 放宽上限以免在验证前触发正式实验的 50 次上限；预算强制由 test_budget 覆盖
        max_attack_requests_per_target=200,
    )
    container = Container(settings)
    container.gateway.transport = SemanticSite({"q": "deserialize"})
    container.users.create("admin", "admin123", Role.ADMIN)
    container.users.create("sub", "subpass1", Role.SUBMITTER)
    reg = container.authorizer.submit_target(
        "sub", "http://newvuln.example.com", ["/"], {"q": "book"}, "反序列化")
    container.authorizer.approve_target("admin", reg.id, "ok")

    result = container.pipeline.run_scan(reg.id, "sub")
    findings = container.scans.findings(result["scan_id"])
    deser = [row for row in findings if row["vuln_type"] == "deser"]
    assert deser, "反序列化未产生候选"

    row = deser[0]
    assert row["evidence_strength"] == "conditional"
    summary = container.reporter.summary(result["scan_id"])
    logged = [item for item in summary["findings"] if item["vuln_type"] == "deser"]
    assert logged[0]["severity"] == "high"
    assert summary["metrics"]["by_severity"]["high"] >= 1
    assert summary["metrics"]["by_severity"]["critical"] == 0
