"""v1.1.5 跨组对照冻结项回归钉（回执 v3.1 §4 / 规则 v3.0 §4.2、§7、§8）。

每条承诺至少一个可执行断言，分六组：

1. **LLM 四条款**：30s 超时、3 次尝试·2s→4s、1024 Token 上限与截断判不合规、
   剩余墙钟不足 30s 不重试当场中止、每次调用留痕；
2. **失败语义**：模型失败中止当前样本并记 INCOMPLETE（不降级规则 Agent）；
   `reject` 决策不执行攻击（v1.1.11 / CR-01 起结论落 INCONCLUSIVE，对外 INCONCLUSIVE，
   不再落 REJECTED / NOT_CONFIRMED，见 `tests/test_reject_and_signing.py`）；
3. **预算口径**：全阶段 HTTP 计数、按样本隔离、审批暂停/恢复与人工耗时；
4. **范围开关**：`WEBVULN_VULN_SCOPE` 解析、未知类型报错、跳过范围外检测器、
   报告打印生效范围；
5. **四态与统计**：外部四态映射、Wilson 95% CI、McNemar 精确检验（可选
   scipy 交叉校验）、三次重复聚合、评测新指标；
6. **四类白名单扩到每类 ≥2 个攻击函数**，以及新增攻击函数的直接行为测试。
"""
from __future__ import annotations

import json
import time
import urllib.error

import pytest

from webvuln.agent.openai_llm import OpenAICompatibleLLM
from webvuln.attacker.attacks.config_probe import ConfigDirectoryListingProbe
from webvuln.attacker.attacks.idor_probe import IDORAccessProbe
from webvuln.attacker.attacks.lfi_probe import (
    LFISensitiveFileProbe, SENSITIVE_FILE_INDICATORS, SENSITIVE_FILE_PAYLOAD,
)
from webvuln.attacker.attacks.sqli_probe import SQLiErrorProbe
from webvuln.application.statistics import (
    aggregate_external_status, mcnemar_exact, mcnemar_from_pairs, wilson_interval,
)
from webvuln.budget import BudgetExceeded, BudgetGuard
from webvuln.config import Settings
from webvuln.container import Container
from webvuln.contracts.agent import (
    LLMProviderError, LLMTimeBudgetError,
)
from webvuln.contracts.attack import REJECT_FUNCTION, default_registry
from webvuln.contracts.budget import KIND_TIME, current_scan_id
from webvuln.contracts.verdict import SQLI_ERROR_PAYLOAD
from webvuln.lab.semantic_site import SemanticSite
from webvuln.models.schemas import (
    CandidateState, ExternalStatus, FindingCandidate, HttpSpec, ResponseSnapshot,
    Role, VulnType, external_status_of, now_iso, uid,
)

try:  # 可选依赖：没装 scipy 只跳过交叉校验，不影响主测试
    from scipy.stats import binomtest as _scipy_binomtest
except Exception:  # noqa: BLE001 — scipy 是可选测试依赖
    _scipy_binomtest = None


# ---------------------------------------------------------------- 通用测试设施
def _settings(tmp_path, **over) -> Settings:
    base = dict(
        db_path=str(tmp_path / "app.db"),
        evidence_dir=str(tmp_path / "evidence"),
        jwt_secret="test-only-secret-0123456789abcdef",
        max_attack_requests_per_target=200,
    )
    base.update(over)
    return Settings(**base)


def _make_container(tmp_path, site: SemanticSite, *, url: str | None = None,
                    params: dict | None = None, llm=None, **over):
    url = url or site.base_url
    params = dict(params or {"q": "book"})
    settings = _settings(tmp_path, **over)
    c = Container(settings, llm_provider=llm)
    c.transport = site
    c.gateway.transport = site
    c.users.create("admin", "admin123", Role.ADMIN)
    c.users.create("sub1", "subpass1", Role.SUBMITTER)
    c.users.create("app1", "apppass1", Role.APPROVER)
    c.users.create("sig1", "sigpass1", Role.SIGNER)
    reg = c.authorizer.submit_target(
        "sub1", url, ["/"], params, "v1.1.5 契约测试", allow_private=False)
    c.authorizer.approve_target("app1", reg.id, "ok")
    return c, reg


class _RecordingLLM:
    """最小 DecisionLLM + drain_calls：既可脚本化返回，也可模拟模型故障。"""

    def __init__(self, responses: list[str] | None = None,
                 error: BaseException | None = None):
        self.responses = list(responses or [])
        self.error = error
        self.prompts: list[str] = []
        self._calls: list[dict] = []

    def complete(self, prompt: str) -> str:
        self.prompts.append(prompt)
        self._calls.append({
            "model": "test-model",
            "attempt": 1,
            "prompt_tokens": None,
            "completion_tokens": None,
            "latency_ms": 0.5,
            "cache_hit": False,
            "status": "http_503" if self.error is not None else "ok",
        })
        if self.error is not None:
            raise self.error
        return self.responses.pop(0) if self.responses else ""

    def drain_calls(self) -> list[dict]:
        out, self._calls = self._calls, []
        return out


def _kinds(container, scan_id: str) -> list[str]:
    return [r.kind for r in container.evidence.for_scan(scan_id)]


def _payloads(container, scan_id: str, kind: str) -> list[dict]:
    return [r.payload for r in container.evidence.for_scan(scan_id)
            if r.kind == kind]


# ================================================================ 1. LLM 四条款
def test_receipt_clause4_defaults():
    s = Settings()
    assert s.llm_timeout_seconds == 30
    assert s.llm_max_retries == 2            # 最多 3 次尝试
    assert s.llm_retry_backoff_seconds == 2  # 2s → 4s
    assert s.llm_max_tokens == 1024
    assert s.llm_min_retry_remaining_seconds == 30


class _FakeResponse:
    def __init__(self, body: str):
        self._body = body.encode("utf-8")

    def read(self) -> bytes:
        return self._body

    def close(self):
        return None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return None


def _ok_body(content: str = "ok", finish: str = "stop",
             usage: dict | None = None) -> str:
    payload = {"choices": [{"message": {"content": content},
                            "finish_reason": finish}]}
    if usage is not None:
        payload["usage"] = usage
    return json.dumps(payload)


def _llm(**kwargs) -> OpenAICompatibleLLM:
    kwargs.setdefault("sleeper", lambda _seconds: None)
    kwargs.setdefault("resolver", lambda host, port: ["93.184.216.34"])
    return OpenAICompatibleLLM(
        "https://api.deepseek.com/v1", "sk-test", "deepseek-chat", **kwargs)


def test_request_carries_max_tokens_and_call_records_usage(monkeypatch):
    captured: dict = {}

    def _fake(request, timeout):
        captured["timeout"] = timeout
        captured["body"] = json.loads(request.data.decode("utf-8"))
        return _FakeResponse(_ok_body(
            "诊断结论", usage={"prompt_tokens": 11, "completion_tokens": 7}))

    monkeypatch.setattr("webvuln.agent.openai_llm._open_no_redirect", _fake)
    llm = _llm()
    assert llm.complete("prompt") == "诊断结论"
    assert captured["body"]["max_tokens"] == 1024
    assert captured["body"]["temperature"] == 0
    assert captured["timeout"] == 30.0

    calls = llm.drain_calls()
    assert len(calls) == 1
    rec = calls[0]
    assert {"model", "attempt", "prompt_tokens", "completion_tokens",
            "latency_ms", "cache_hit", "status"} <= set(rec)
    assert rec["status"] == "ok" and rec["attempt"] == 1
    assert rec["prompt_tokens"] == 11 and rec["completion_tokens"] == 7
    assert rec["cache_hit"] is False and rec["model"] == "deepseek-chat"
    assert llm.drain_calls() == []


def test_truncated_output_is_invalid_output_and_not_retried(monkeypatch):
    calls: list[int] = []
    slept: list[float] = []

    def _fake(request, timeout):
        calls.append(1)
        return _FakeResponse(_ok_body("{cut off", finish="length"))

    monkeypatch.setattr("webvuln.agent.openai_llm._open_no_redirect", _fake)
    llm = _llm(sleeper=slept.append)
    with pytest.raises(LLMProviderError) as excinfo:
        llm.complete("prompt")

    assert "截断" in str(excinfo.value) or "max_tokens" in str(excinfo.value)
    assert len(calls) == 1, "截断按不合规输出处理，不重试"
    assert slept == []
    assert [r["status"] for r in llm.drain_calls()] == ["invalid_output"]


def test_default_retry_schedule_is_three_attempts_2s_then_4s(monkeypatch):
    calls: list[int] = []
    slept: list[float] = []

    def _fake(request, timeout):
        calls.append(1)
        raise urllib.error.HTTPError(
            "https://api.deepseek.com/v1/chat/completions", 503, "err", {},
            _FakeResponse('{"error": "busy"}'))

    monkeypatch.setattr("webvuln.agent.openai_llm._open_no_redirect", _fake)
    llm = _llm(sleeper=slept.append)   # 默认 max_retries=2, backoff=2.0
    with pytest.raises(LLMProviderError) as excinfo:
        llm.complete("prompt")

    assert len(calls) == 3, "最多 3 次尝试（2 次自动重试）"
    assert slept == [2.0, 4.0]
    assert "2 次后仍不可用" in str(excinfo.value)
    log = llm.drain_calls()
    assert [r["attempt"] for r in log] == [1, 2, 3]
    assert {r["status"] for r in log} == {"http_503"}


def test_remaining_under_30s_aborts_without_retry(monkeypatch):
    calls: list[int] = []
    slept: list[float] = []

    def _fake(request, timeout):
        calls.append(1)
        raise urllib.error.HTTPError(
            "https://api.deepseek.com/v1/chat/completions", 503, "err", {},
            _FakeResponse('{"error": "busy"}'))

    monkeypatch.setattr("webvuln.agent.openai_llm._open_no_redirect", _fake)
    llm = _llm(sleeper=slept.append)
    deadline = time.monotonic() + 29.0
    with pytest.raises(LLMTimeBudgetError) as excinfo:
        llm.complete_with_deadline("prompt", deadline)

    assert len(calls) == 1, "剩余时间不足 30s 不发起重试"
    assert slept == [], "也不该再等待退避"
    assert excinfo.value.remaining_seconds is not None
    assert [r["status"] for r in llm.drain_calls()] == ["http_503"]


def test_expired_deadline_never_sends_request(monkeypatch):
    calls: list[int] = []

    def _fake(request, timeout):
        calls.append(1)
        return _FakeResponse(_ok_body("ok"))

    monkeypatch.setattr("webvuln.agent.openai_llm._open_no_redirect", _fake)
    llm = _llm()
    with pytest.raises(LLMTimeBudgetError):
        llm.complete_with_deadline("prompt", time.monotonic() - 1.0)
    assert calls == []
    assert llm.drain_calls() == []


# ======================================================== 2. 失败语义与 reject
def test_model_failure_marks_sample_incomplete_and_aborts_remaining(tmp_path):
    site = SemanticSite({"q": "sql", "name": "echo"},
                        base_url="http://vuln.example.com")
    llm = _RecordingLLM(error=LLMProviderError("503 服务不可用"))
    c, reg = _make_container(
        tmp_path, site, params={"q": "book", "name": "x"},
        llm=llm, agent_mode="llm", llm_model="test-model")
    result = c.pipeline.run_scan(reg.id, "sub1")

    # 2 个候选，但模型在第一个候选上失败即中止当前样本，不降级规则 Agent
    assert result["candidates"] == 2
    assert result["incomplete"] == 1
    assert result["auto_executed"] == 0 and result["rejected"] == 0
    assert result["status"] == "incomplete"
    assert c.db.one("SELECT status FROM scans WHERE id=?",
                    (result["scan_id"],))["status"] == "incomplete"

    rows = c.db.query(
        "SELECT con.state, con.decided_by, c.vuln_type FROM candidates c"
        " JOIN conclusions con ON con.candidate_id=c.id")
    assert len(rows) == 1
    assert rows[0]["state"] == CandidateState.INCOMPLETE.value
    assert rows[0]["decided_by"] == "agent:llm-incomplete"
    assert len(llm.prompts) == 1, "中止后不得继续对后续候选调用模型"

    kinds = _kinds(c, result["scan_id"])
    assert "budget_exceeded" not in kinds
    assert "attack_request" not in kinds and "attack_response" not in kinds
    incomplete_ev = _payloads(c, result["scan_id"], "candidate_incomplete")
    assert incomplete_ev[0]["kind"] == "model_failure"
    assert "503" in incomplete_ev[0]["reason"]
    scan_ev = _payloads(c, result["scan_id"], "scan_incomplete")
    assert scan_ev[0]["kind"] == "model_failure"
    assert scan_ev[0]["remaining_candidates"] == 1
    llm_calls = _payloads(c, result["scan_id"], "llm_call")
    assert llm_calls and llm_calls[0]["status"] == "http_503"
    decision_ev = _payloads(c, result["scan_id"], "decision")
    assert all(ev["decision_source"] == "llm" for ev in decision_ev)
    assert c.evidence.verify_scan(result["scan_id"]) is True

    # 对外评测：两个真值样本都按未完成计（已匹配候选 INCOMPLETE + 未处理样本
    # 因扫描状态 incomplete 也记 INCOMPLETE），而不是把未处理样本当"未确认"
    c.evaluations.load_truth_entries([
        {"vuln_type": "sqli", "endpoint": "/", "parameter": "q", "is_vulnerable": True},
        {"vuln_type": "xss", "endpoint": "/", "parameter": "name", "is_vulnerable": True},
    ], "contract")
    ev = c.evaluations.evaluate(result["scan_id"], "contract")
    assert ev["scan_status"] == "incomplete"
    assert ev["metrics"]["EXTERNAL_STATUS_COUNTS"]["INCOMPLETE"] == 2
    assert ev["metrics"]["FN"] == 2 and ev["metrics"]["TP"] == 0
    assert ev["metrics"]["COMPLETION"] == 0.0
    assert all(p["external_status"] == "INCOMPLETE" for p in ev["per_sample"])


def test_llm_reject_decision_skips_attack_and_maps_to_inconclusive(tmp_path):
    """v1.1.11（CR-01）口径：reject 不验证 → INCONCLUSIVE（证据不足）。

    原断言按 v1.1.5 旧语义写的是 REJECTED / NOT_CONFIRMED；CR-2026-002 CR-01
    书面确认了 reject 归类口径（未走完关键验证步骤的记证据不足），本用例随
    口径修正，断言改为：状态 INCONCLUSIVE、对外 INCONCLUSIVE、单列 agent_reject。
    """
    site = SemanticSite({"q": "sql"}, base_url="http://vuln.example.com")
    llm = _RecordingLLM([json.dumps({
        "function_name": REJECT_FUNCTION,
        "reason": "证据不足，不验证",
        "expected_result": "不确认",
    })])
    c, reg = _make_container(
        tmp_path, site, llm=llm, agent_mode="llm", llm_model="test-model")
    result = c.pipeline.run_scan(reg.id, "sub1")

    assert result["candidates"] == 1
    assert result["rejected"] == 1 and result["agent_reject"] == 1
    assert result["auto_executed"] == 0 and result["pending_approval"] == 0
    assert result["status"] == "finished"
    assert all(r.context != "attack" for r in site.requests), "reject 不消耗攻击请求"

    con = c.db.one("SELECT * FROM conclusions")
    assert con["state"] == CandidateState.INCONCLUSIVE.value
    assert con["decided_by"] == "agent:llm-reject"
    assert c.db.one("SELECT COUNT(*) AS n FROM conclusions WHERE state='REJECTED'")["n"] == 0
    decision_ev = _payloads(c, result["scan_id"], "decision")[0]
    assert decision_ev["function_name"] == REJECT_FUNCTION
    assert _payloads(c, result["scan_id"], "llm_call"), "调用仍须留痕"
    assert c.evidence.verify_scan(result["scan_id"]) is True

    summary = c.reporter.summary(result["scan_id"])
    assert summary["findings"][0]["external_status"] == "INCONCLUSIVE"
    assert summary["metrics"]["agent_reject"] == 1
    rendered = c.reporter.render(result["scan_id"], "md")
    assert "对外状态" in rendered and "生效范围" in rendered
    assert "不验证(agent_reject)=1" in rendered

    # 对外四态：阳性真值样本、未验证 → INCONCLUSIVE（证据不足）→ 不计 TP，记 FN；
    # 不是 INCOMPLETE（流程走完了），也不是 NOT_CONFIRMED（没验证过不能算排除）
    c.evaluations.load_truth_entries([
        {"vuln_type": "sqli", "endpoint": "/", "parameter": "q", "is_vulnerable": True},
    ], "contract")
    ev = c.evaluations.evaluate(result["scan_id"], "contract")
    assert ev["per_sample"][0]["external_status"] == "INCONCLUSIVE"
    assert ev["metrics"]["FN"] == 1 and ev["metrics"]["INCOMPLETE"] == 0
    assert ev["metrics"]["INCONCLUSIVE_SAMPLES"] == 1


def test_llm_success_scan_writes_decision_and_llm_call_evidence(tmp_path):
    site = SemanticSite({"q": "sql"}, base_url="http://vuln.example.com")
    llm = _RecordingLLM([json.dumps({
        "function_name": "sqli_boolean_probe",
        "reason": "恒真/恒假响应长度差显著",
        "expected_result": "长度差",
    })])
    c, reg = _make_container(
        tmp_path, site, llm=llm, agent_mode="llm", llm_model="test-model")
    result = c.pipeline.run_scan(reg.id, "sub1")

    assert result["auto_executed"] == 1 and result["status"] == "finished"
    decision_ev = _payloads(c, result["scan_id"], "decision")[0]
    assert decision_ev["decision_source"] == "llm"
    assert decision_ev["function_name"] == "sqli_boolean_probe"
    llm_calls = _payloads(c, result["scan_id"], "llm_call")
    assert len(llm_calls) == 1
    assert llm_calls[0]["model"] == "test-model"
    assert llm_calls[0]["cache_hit"] is False


# ================================================================ 3. 预算口径
def test_detector_probes_count_toward_request_budget(tmp_path):
    site = SemanticSite({"q": "sql"}, base_url="http://vuln.example.com")
    c, reg = _make_container(tmp_path, site, max_attack_requests_per_target=1)
    result = c.pipeline.run_scan(reg.id, "sub1")

    assert result["status"] == "stopped_budget"
    assert "请求" in result["budget_stopped"]
    assert len(site.requests) == 1
    assert all(r.context != "attack" for r in site.requests)
    snap = c.budget.snapshot(result["scan_id"])
    assert snap["requests_used"] == 1
    assert snap["limits"]["max_attack_requests_per_target"] == 1
    assert "budget_exceeded" in _kinds(c, result["scan_id"])
    assert c.evidence.verify_scan(result["scan_id"]) is True


def test_egress_charges_current_scan_from_contextvar(tmp_path):
    site = SemanticSite({}, base_url="http://vuln.example.com")
    c, _reg = _make_container(tmp_path, site, max_attack_requests_per_target=2)
    c.budget.start_scan("scan-A", "http://vuln.example.com")
    c.budget.start_scan("scan-B", "http://vuln.example.com")
    spec = HttpSpec(method="GET", url="http://vuln.example.com",
                    params={"q": "1"})

    token = current_scan_id.set("scan-A")
    try:
        c.gateway.send(spec)
        c.gateway.send(spec)
    finally:
        current_scan_id.reset(token)

    token = current_scan_id.set("scan-B")
    try:
        c.gateway.send(spec)
    finally:
        current_scan_id.reset(token)

    assert c.budget.snapshot("scan-A")["requests_used"] == 2
    assert c.budget.snapshot("scan-B")["requests_used"] == 1
    assert c.budget.snapshot()["requests_by_scan"]["scan-A"] == 2


def test_pause_resume_and_manual_wait_timing(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr("webvuln.budget.time.monotonic", lambda: clock[0])
    guard = BudgetGuard(Settings(scan_timeout_seconds=300))
    guard.start_scan("s1", "http://a/")

    clock[0] = 1010.0
    guard.pause_scan("s1")            # 进入人工审批：墙钟暂停
    clock[0] = 1100.0
    assert guard.remaining_seconds("s1") == 290.0
    assert guard.snapshot("s1")["elapsed_seconds"] == 10.0

    assert guard.resume_scan("s1") == 90.0   # 暂停时长补回截止时刻
    guard.record_approval_time("s1", 90.0)   # 人工耗时单列
    assert guard.remaining_seconds("s1") == 290.0
    snap = guard.snapshot("s1")
    assert snap["paused_seconds"] == 90.0
    assert snap["approval_wait_seconds"] == 90.0

    clock[0] = 1380.0                 # 活跃耗时 290s，未超时
    guard.check_time("审批后执行", "s1")
    clock[0] = 1401.0                 # 活跃耗时 311s，超时
    with pytest.raises(BudgetExceeded) as excinfo:
        guard.check_time("审批后执行", "s1")
    assert excinfo.value.kind == KIND_TIME


def test_medium_risk_scan_pauses_clock_until_approved(tmp_path, monkeypatch):
    clock = [2000.0]
    monkeypatch.setattr("webvuln.budget.time.monotonic", lambda: clock[0])
    site = SemanticSite({"page": "path"}, base_url="http://lfi.example.com")
    c, reg = _make_container(
        tmp_path, site, url="http://lfi.example.com",
        params={"page": "home", "q": "book"}, scan_timeout_seconds=300)
    result = c.pipeline.run_scan(reg.id, "sub1")
    assert result["pending_approval"] == 1

    clock[0] = 2050.0        # 暂停期间时钟走过 50s
    assert c.budget.snapshot(result["scan_id"])["elapsed_seconds"] == 0.0
    decision = c.db.one("SELECT * FROM decisions WHERE risk_level='medium'")
    clock[0] = 2300.0        # 审批等待 300s（把原始 300s 墙钟都"等"完了）
    c.pipeline.execute_approved("app1", decision["id"], "reject", "暂不验证")

    snap = c.budget.snapshot(result["scan_id"])
    assert snap["paused_seconds"] == 300.0
    assert snap["approval_wait_seconds"] >= 0.0
    assert "approval" in _kinds(c, result["scan_id"])
    approval_ev = _payloads(c, result["scan_id"], "approval")[-1]
    assert "manual_wait_seconds" in approval_ev


# ================================================================ 4. 范围开关
def test_vuln_scope_parsing_and_unknown_type_rejected(tmp_path):
    assert Settings(vuln_scope=" SQLi, lfi,,idor,Sqli ").vuln_scope_types() == [
        "sqli", "lfi", "idor"]
    assert Settings(vuln_scope="").vuln_scope_types() == []
    with pytest.raises(ValueError, match="nope"):
        Container(_settings(tmp_path, vuln_scope="sqli,nope"))


def test_scope_skips_out_of_scope_detectors_and_stays_within_50(tmp_path):
    site = SemanticSite({"q": "sql", "name": "echo"},
                        base_url="http://vuln.example.com")
    c, reg = _make_container(
        tmp_path, site, params={"q": "book", "name": "x"},
        vuln_scope="sqli,lfi,idor,config",
        max_attack_requests_per_target=50)   # 正式实验的 50 次上限
    result = c.pipeline.run_scan(reg.id, "sub1")

    assert result["status"] == "finished"
    assert result["candidates"] == 1
    types = [r["vuln_type"] for r in c.db.query(
        "SELECT DISTINCT vuln_type FROM candidates")]
    assert types == ["sqli"], "xss 不在正式范围内，检测器应跳过、不耗预算"
    assert c.budget.snapshot(result["scan_id"])["requests_used"] <= 50

    scan_start = _payloads(c, result["scan_id"], "scan_start")[0]
    assert scan_start["vuln_scope"] == ["sqli", "lfi", "idor", "config"]
    summary = c.reporter.summary(result["scan_id"])
    assert summary["vuln_scope"] == ["sqli", "lfi", "idor", "config"]
    rendered = c.reporter.render(result["scan_id"], "md")
    assert "生效范围" in rendered and "sqli" in rendered


# ================================================================ 5. 四态与统计
def test_external_status_mapping_branches():
    assert external_status_of(CandidateState.CONFIRMED) == ExternalStatus.CONFIRMED
    assert external_status_of("CONFIRMED", "conditional") == ExternalStatus.INCONCLUSIVE
    assert external_status_of(CandidateState.SUSPECTED) == ExternalStatus.INCONCLUSIVE
    assert external_status_of(CandidateState.INCONCLUSIVE) == ExternalStatus.INCONCLUSIVE
    assert external_status_of(CandidateState.INCOMPLETE) == ExternalStatus.INCOMPLETE
    assert external_status_of(None) == ExternalStatus.INCOMPLETE
    assert external_status_of(CandidateState.REJECTED) == ExternalStatus.NOT_CONFIRMED


def test_wilson_interval_known_values_and_boundaries():
    ci = wilson_interval(5, 10)
    assert ci["method"] == "wilson"
    assert abs(ci["lower"] - 0.236593) < 1e-5
    assert abs(ci["upper"] - 0.763407) < 1e-5

    perfect = wilson_interval(10, 10)
    assert perfect["upper"] == 1.0
    assert 0.6 < perfect["lower"] < 0.8
    none_hit = wilson_interval(0, 10)
    assert none_hit["lower"] == 0.0 and 0.2 < none_hit["upper"] < 0.3
    assert wilson_interval(0, 0) is None       # 未度量，不用 0 冒充


def test_mcnemar_exact_known_values():
    assert mcnemar_exact(0, 0)["p_value"] == 1.0
    assert mcnemar_exact(0, 5)["p_value"] == pytest.approx(0.0625)
    assert mcnemar_exact(1, 5)["p_value"] == pytest.approx(0.21875)
    assert mcnemar_exact(10, 0)["p_value"] == pytest.approx(2 / 1024)
    assert mcnemar_exact(3, 7)["p_value"] == mcnemar_exact(7, 3)["p_value"]
    with pytest.raises(ValueError):
        mcnemar_exact(-1, 2)

    res = mcnemar_from_pairs([False] * 6, [False] * 4 + [True] * 2)
    assert (res["b"], res["c"], res["n"], res["pairs"]) == (2, 0, 2, 6)
    assert res["p_value"] == pytest.approx(0.5)


@pytest.mark.skipif(_scipy_binomtest is None,
                    reason="scipy 未安装：跳过与 scipy 的交叉校验")
def test_statistics_cross_checked_with_scipy():
    for k, n in [(0, 10), (5, 10), (10, 10), (3, 7), (17, 40)]:
        ours = wilson_interval(k, n)
        ref = _scipy_binomtest(k, n).proportion_ci(confidence_level=0.95,
                                                   method="wilson")
        assert ours["lower"] == pytest.approx(ref.low, abs=1e-5)
        assert ours["upper"] == pytest.approx(ref.high, abs=1e-5)
    for b, c in [(0, 5), (1, 5), (3, 7), (10, 0), (12, 9)]:
        ours = mcnemar_exact(b, c)["p_value"]
        ref = _scipy_binomtest(min(b, c), b + c, 0.5).pvalue
        assert ours == pytest.approx(ref, abs=1e-9)


def test_repeat_aggregation_mode_and_conservative_tie_break():
    assert aggregate_external_status(["CONFIRMED", "CONFIRMED", "NOT_CONFIRMED"]) \
        == "CONFIRMED"
    assert aggregate_external_status(["CONFIRMED", "NOT_CONFIRMED"]) \
        == "NOT_CONFIRMED"          # 平票取保守
    assert aggregate_external_status(["INCONCLUSIVE", "NOT_CONFIRMED"]) \
        == "INCONCLUSIVE"
    assert aggregate_external_status(["INCOMPLETE", "INCONCLUSIVE"]) == "INCOMPLETE"
    assert aggregate_external_status(
        ["NOT_CONFIRMED", "INCOMPLETE", "INCONCLUSIVE"]) == "INCOMPLETE"
    assert aggregate_external_status([]) == "INCOMPLETE"


def test_evaluation_metrics_per_sample_repeats_and_compare(container, approved_target):
    result = container.pipeline.run_scan(approved_target.id, "sub1")
    scan_id = result["scan_id"]
    container.evaluations.load_truth_entries([
        {"vuln_type": "sqli", "endpoint": "/", "parameter": "q", "is_vulnerable": True},
        {"vuln_type": "sqli", "endpoint": "/", "parameter": "lang", "is_vulnerable": False},
    ], "contract")

    ev = container.evaluations.evaluate(scan_id, "contract")
    m = ev["metrics"]
    assert (m["TP"], m["FP"], m["FN"], m["TN"]) == (1, 0, 0, 1)
    assert m["F1"] == 1.0 and m["SPECIFICITY"] == 1.0 and m["COMPLETION"] == 1.0
    assert m["EXTERNAL_STATUS_COUNTS"] == {
        "CONFIRMED": 1, "NOT_CONFIRMED": 1, "INCONCLUSIVE": 0, "INCOMPLETE": 0}
    for key in ("PRECISION_CI", "RECALL_CI", "SPECIFICITY_CI", "COMPLETION_CI"):
        assert m[key] and m[key]["method"] == "wilson"
    assert len(ev["per_sample"]) == 2
    assert {p["parameter"] for p in ev["per_sample"]} == {"q", "lang"}
    assert ev["metrics"]["by_category"]["sqli"]["TP"] == 1
    assert "sqli" in m["by_category"]

    repeats = container.evaluations.evaluate_repeats(
        [scan_id, scan_id, scan_id], "contract")
    assert repeats["runs"] == 3 and len(repeats["per_run"]) == 3
    assert repeats["metrics"]["TP"] == 1
    by_param = {p["parameter"]: p for p in repeats["per_sample"]}
    assert by_param["q"]["external_status"] == "CONFIRMED"
    assert by_param["q"]["run_statuses"] == ["CONFIRMED"] * 3
    assert by_param["lang"]["external_status"] == "NOT_CONFIRMED"

    # 自己与自己配对：b=c=0，p=1.0，不应出现"虚假显著"
    cmp = container.evaluations.compare(scan_id, scan_id, "contract")
    assert cmp["paired_samples"] == 2
    assert (cmp["b"], cmp["c"], cmp["p_value"]) == (0, 0, 1.0)
    assert {p["sample_id"] for p in cmp["per_sample"]} == {
        p["sample_id"] for p in ev["per_sample"]}


# ================================================== 6. 白名单扩充与新增攻击函数
def test_whitelist_has_two_functions_per_scope_type_and_no_reject():
    registry = default_registry()
    names = {fn.meta.name for fn in registry.all()}
    for name in ("sqli_boolean_probe", "sqli_error_probe",
                 "lfi_traversal_probe", "lfi_sensitive_file_probe",
                 "idor_read_probe", "idor_access_probe",
                 "config_exposure_probe", "config_directory_listing_probe"):
        assert name in names
    counts = {}
    for fn in registry.all():
        counts[fn.meta.vuln_type.value] = counts.get(fn.meta.vuln_type.value, 0) + 1
    for vuln_type in ("sqli", "lfi", "idor", "config"):
        assert counts.get(vuln_type, 0) >= 2, f"{vuln_type} 白名单不足 2 个函数"
    # reject 是决策级选项，不是可执行攻击函数
    assert REJECT_FUNCTION == "reject" and REJECT_FUNCTION not in names


def _candidate(vt: VulnType, param: str = "q",
               endpoint: str = "http://vuln.example.com/") -> FindingCandidate:
    return FindingCandidate(
        id=uid("cand"), scan_id="s1", target_id="t1", vuln_type=vt,
        endpoint=endpoint, parameter=param, claim="test", detector="test",
        created_at=now_iso())


class _StubGateway:
    def __init__(self, responses: list[ResponseSnapshot],
                 identity_b: bool = False, b_responses=None):
        self.responses = list(responses)
        self.b_responses = list(b_responses or [])
        self.identity_b = identity_b
        self.specs: list[HttpSpec] = []
        self.b_specs: list[HttpSpec] = []

    def send_attack(self, spec: HttpSpec) -> ResponseSnapshot:
        self.specs.append(spec)
        return self.responses.pop(0)

    def identity_configured(self, url: str, identity: str) -> bool:
        return identity == "b" and self.identity_b

    def send_attack_as_b(self, spec: HttpSpec) -> ResponseSnapshot:
        self.b_specs.append(spec)
        return self.b_responses.pop(0)


def test_sqli_error_probe_matches_error_signature():
    base = HttpSpec(method="GET", url="http://vuln.example.com/",
                    params={"q": "book"})
    gw = _StubGateway([ResponseSnapshot(
        status_code=500,
        body="sqlite3.OperationalError: unrecognized token: \"'\"")])
    res = SQLiErrorProbe().execute(gw, _candidate(VulnType.SQLI), base, "d1")
    assert res.matched is True
    assert gw.specs[0].params["q"].endswith(SQLI_ERROR_PAYLOAD)

    gw2 = _StubGateway([ResponseSnapshot(status_code=200, body="<html>ok</html>")])
    res2 = SQLiErrorProbe().execute(gw2, _candidate(VulnType.SQLI), base, "d2")
    assert res2.matched is False


def test_lfi_sensitive_file_probe_matches_shadow_lines():
    base = HttpSpec(method="GET", url="http://vuln.example.com/",
                    params={"page": "home"})
    marker = SENSITIVE_FILE_INDICATORS[0]
    gw = _StubGateway([ResponseSnapshot(
        status_code=200, body=f"{marker}root:/root:/bin/bash\n")])
    res = LFISensitiveFileProbe().execute(
        gw, _candidate(VulnType.LFI, "page"), base, "d1")
    assert res.matched is True
    assert gw.specs[0].params["page"] == SENSITIVE_FILE_PAYLOAD

    gw2 = _StubGateway([ResponseSnapshot(status_code=200, body="<html>home</html>")])
    res2 = LFISensitiveFileProbe().execute(
        gw2, _candidate(VulnType.LFI, "page"), base, "d2")
    assert res2.matched is False


def test_config_directory_listing_probe_checks_parent_dir_and_status():
    cand = _candidate(VulnType.CONFIG, "",
                      "http://vuln.example.com/.git/HEAD")
    gw = _StubGateway([ResponseSnapshot(
        status_code=200, body="<html><title>Index of /.git</title></html>")])
    res = ConfigDirectoryListingProbe().execute(gw, cand, HttpSpec(
        method="GET", url=cand.endpoint), "d1")
    assert res.matched is True
    assert gw.specs[0].url == "http://vuln.example.com/.git/"

    gw2 = _StubGateway([ResponseSnapshot(
        status_code=404, body="<title>Index of /.git</title>")])
    res2 = ConfigDirectoryListingProbe().execute(gw2, cand, HttpSpec(
        method="GET", url=cand.endpoint), "d2")
    assert res2.matched is False, "404 即便含特征词也不算暴露"


def test_idor_access_probe_identity_b_branches():
    cand = _candidate(VulnType.IDOR, "id", "http://vuln.example.com/")
    base = HttpSpec(method="GET", url="http://vuln.example.com/",
                    params={"id": "1"})
    probe = IDORAccessProbe()

    # 没有第二身份：只能判疑似（对外映射 INCONCLUSIVE）
    no_b = _StubGateway([ResponseSnapshot(status_code=200, body="secret")])
    res = probe.execute(no_b, cand, base, "d1")
    assert res.matched is False and res.suspected is True
    assert len(no_b.specs) == 1

    # 第二身份读到同一内容且重放稳定 → 越权成立
    ok = _StubGateway(
        [ResponseSnapshot(status_code=200, body="secret")],
        identity_b=True,
        b_responses=[ResponseSnapshot(status_code=200, body="secret"),
                     ResponseSnapshot(status_code=200, body="secret")])
    res_ok = probe.execute(ok, cand, base, "d2")
    assert res_ok.matched is True and res_ok.suspected is False
    assert len(ok.b_specs) == 2

    # 第二身份被 403 拒绝 → 访问控制生效，不算越权
    denied = _StubGateway(
        [ResponseSnapshot(status_code=200, body="secret")],
        identity_b=True,
        b_responses=[ResponseSnapshot(status_code=403, body="forbidden"),
                     ResponseSnapshot(status_code=403, body="forbidden")])
    res_denied = probe.execute(denied, cand, base, "d3")
    assert res_denied.matched is False and res_denied.suspected is False

    # 第二身份响应不稳定 → 仅疑似
    unstable = _StubGateway(
        [ResponseSnapshot(status_code=200, body="secret")],
        identity_b=True,
        b_responses=[ResponseSnapshot(status_code=200, body="secret"),
                     ResponseSnapshot(status_code=200, body="secret-2")])
    res_unstable = probe.execute(unstable, cand, base, "d4")
    assert res_unstable.matched is False and res_unstable.suspected is True
