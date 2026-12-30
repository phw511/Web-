"""跨层共享的数据模型（pydantic）。

设计约定：所有模块间传递的域对象必须来自本模块，层与层之间
不互相 import 实现，只依赖 contracts 中的抽象与本模块的模型。
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


def uid(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class Role(str, Enum):
    ADMIN = "admin"
    SUBMITTER = "submitter"
    APPROVER = "approver"
    SIGNER = "signer"


class VulnType(str, Enum):
    SQLI = "sqli"
    XSS = "xss"
    LFI = "lfi"
    IDOR = "idor"
    CONFIG = "config"
    # v1.1.0 扩展：服务端三类 + 认证配置三类 + 模板反序列化两类
    SSRF = "ssrf"
    CMDI = "cmdi"
    XXE = "xxe"
    CORS = "cors"
    JWT = "jwt"
    REDIRECT = "redirect"
    SSTI = "ssti"
    DESER = "deser"


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Severity(str, Enum):
    """漏洞严重度：与"攻击函数风险等级"是两个概念。

    `RiskLevel` 约束的是**验证动作**会不会造成影响（是否需要人工审批），
    `Severity` 描述的是**漏洞本身**若被利用的后果。把两者混用会让
    "只读探测"被当成"低危漏洞"，报告也就失去排序意义。
    """

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


# 严重度按漏洞类型的唯一映射。新增类型必须在这里登记，否则前端会落回灰色，
# 报告也无法按严重度排序（v1.1.0 的 `Stats.vue` 只覆盖 5 种类型）。
SEVERITY_BY_VULN_TYPE: dict[str, Severity] = {
    "cmdi": Severity.CRITICAL,      # 命令执行，通常可直接拿到 shell
    "ssti": Severity.CRITICAL,      # 模板注入，等价于服务端代码执行
    "deser": Severity.CRITICAL,     # 反序列化，通常等价于 RCE
    "sqli": Severity.HIGH,
    "xxe": Severity.HIGH,
    "ssrf": Severity.HIGH,
    "lfi": Severity.HIGH,
    "jwt": Severity.HIGH,
    "idor": Severity.HIGH,
    "xss": Severity.MEDIUM,
    "cors": Severity.MEDIUM,
    "config": Severity.MEDIUM,
    "redirect": Severity.LOW,
}

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


class EvidenceStrength(str, Enum):
    """证据强度：区分"行为已确认"与"前置条件已确认、利用链未验证"。

    引入它是因为 `SEVERITY_BY_VULN_TYPE` 那句话不再总成立。反序列化按类型是
    CRITICAL（可反序列化通常等价 RCE），但通用扫描器能确认的只是"端点在反序列化
    攻击者可控的字节"——有没有可用 gadget 取决于目标类路径，扫描器无从得知。
    把这种情况按 CRITICAL 报，等于用漏洞类型的上限冒充本次结论的证据。

    默认 `CONFIRMED`：既有检测器的结论本来都是"行为已确认"，不因为新增这个
    维度而改变任何历史结论。
    """

    CONFIRMED = "confirmed"        # 行为本身已确认（如注入使响应产生差异）
    CONDITIONAL = "conditional"    # 前置条件已确认，利用链/影响未验证


# 只登记"利用链未验证时应当降级"的类型。没登记的类型，证据强度不影响严重度
# ——不能因为新增了这个维度，就顺手把别的类型的结论悄悄改低。
CONDITIONAL_SEVERITY: dict[str, Severity] = {
    "deser": Severity.HIGH,
}


def severity_of(vuln_type, evidence_strength=None) -> Severity:
    """按漏洞类型取严重度；未知类型按 MEDIUM 处理并保持可排序。

    不抛异常：报告/统计不应因为某个历史类型未登记就整页失败。

    `evidence_strength` 可选：给出 `conditional` 时，对登记在
    `CONDITIONAL_SEVERITY` 的类型取降级后的严重度。默认（None / confirmed）
    与历史行为完全一致。
    """
    key = str(getattr(vuln_type, "value", vuln_type) or "").lower()
    base = SEVERITY_BY_VULN_TYPE.get(key, Severity.MEDIUM)
    strength = getattr(evidence_strength, "value", evidence_strength)
    if strength == EvidenceStrength.CONDITIONAL.value:
        return CONDITIONAL_SEVERITY.get(key, base)
    return base


class EvidenceLevel(str, Enum):
    CLAIM = "ClaimOnly"
    STATIC = "Static"
    OBSERVED = "Observed"
    REPRODUCED = "Reproduced"


class CandidateState(str, Enum):
    CANDIDATE = "CANDIDATE"
    ATTACKED = "ATTACKED"
    CONFIRMED = "CONFIRMED"
    # 疑似：证据指向漏洞，但单身份/单次观测不足以排除"公开数据"等正常解释。
    # 典型场景是 IDOR——没有第二个身份就无法证明"读到了别人的对象"。
    # 该状态不可签署、不计入 TP（见 reporter / evaluation）。
    SUSPECTED = "SUSPECTED"
    REJECTED = "REJECTED"
    INCONCLUSIVE = "INCONCLUSIVE"
    # v1.1.5（跨组对照冻结项）：因预算耗尽、模型/检测故障或挂起而未走完流程。
    # 与 INCONCLUSIVE 的区别是"没走完"而不是"走完了但证据不足"。
    INCOMPLETE = "INCOMPLETE"


class ExternalStatus(str, Enum):
    """对外统一四态（跨组对照规则 v3.0 §7）。

    内部状态保留更细的语义，导出/评测时统一映射到这四态，避免双方对
    "疑似/排除/挂起"各自解释。
    """

    CONFIRMED = "CONFIRMED"
    NOT_CONFIRMED = "NOT_CONFIRMED"
    INCONCLUSIVE = "INCONCLUSIVE"
    INCOMPLETE = "INCOMPLETE"


def external_status_of(
    state: "CandidateState | str | None",
    evidence_strength: str | None = None,
) -> ExternalStatus:
    """内部状态 → 对外四态（v3.1 回执 2.5 的三分支映射）。

    - CONFIRMED：证据强度为 confirmed 才算已确认；conditional（如反序列化
      只能证明"会反序列化攻击者字节"）按证据不足处理；
    - INCONCLUSIVE / SUSPECTED：流程结束但凭现有证据无法判断（SUSPECTED 的
      缺关键一步——如单身份 IDOR——归入证据不足，而不是一律"未确认"）；
    - REJECTED：检查充分且未达到确认标准 → 未确认；
    - INCOMPLETE 或尚无结论（PENDING/None）：未走完流程 → 未完成。
    """
    if state is None:
        return ExternalStatus.INCOMPLETE
    raw = state.value if isinstance(state, Enum) else str(state)
    strength = (evidence_strength or "confirmed").lower()
    if raw == CandidateState.CONFIRMED.value:
        if strength == "conditional":
            return ExternalStatus.INCONCLUSIVE
        return ExternalStatus.CONFIRMED
    if raw in (CandidateState.INCONCLUSIVE.value, CandidateState.SUSPECTED.value):
        return ExternalStatus.INCONCLUSIVE
    if raw == CandidateState.INCOMPLETE.value:
        return ExternalStatus.INCOMPLETE
    if raw == CandidateState.REJECTED.value:
        return ExternalStatus.NOT_CONFIRMED
    # CANDIDATE / ATTACKED（未产生结论）等中间态一律视为未完成
    return ExternalStatus.INCOMPLETE


class TargetStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


class ApprovalKind(str, Enum):
    TARGET = "target"
    ATTACK = "attack"


class HttpSpec(BaseModel):
    """一次出站 HTTP 请求的描述。检测/攻击模块只构造 HttpSpec，
    实际发送只能经授权层 EgressGateway（唯一网络出口）。

    context：流量来源标记。检测探测为 `probe`，模拟攻击为 `attack`
    （由 EgressGateway.send_attack 打标，攻击函数不必自己关心），
    供出口计数与证据分类使用（计划书 4.1 / 9 章）。
    """

    method: str = "GET"
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    params: dict[str, str] = Field(default_factory=dict)
    data: Optional[str] = None
    context: str = "probe"
    # v1.1.9：清单声明的 LFI 成功标记（旁路标注/样本字段汇总）。只是进程内
    # 判定元数据，传输层不发送；由检测引擎与 `_attack_base` 从目标透传，
    # 使中危审批后的 LFI 探针与检测器用同一份标记。
    lfi_markers: tuple[str, ...] = ()
    # v1.1.10：清单说明/请求模板里解析出的对象编号提示（进程内元数据，不发送）。
    # IDOR 在 1、2 均非 200 时用它扩大候选对象来源，不再假设对象从 1 开始。
    id_hints: tuple[str, ...] = ()


class ResponseSnapshot(BaseModel):
    status_code: int
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = ""
    elapsed_ms: int = 0


class TargetRegistration(BaseModel):
    id: str
    url: str                                   # 规范化为 origin，如 http://host:port
    scope_paths: list[str] = Field(default_factory=lambda: ["/"])
    base_params: dict[str, str] = Field(default_factory=dict)
    justification: str = ""
    submitted_by: str
    submitted_at: str
    status: TargetStatus = TargetStatus.PENDING
    approved_by: Optional[str] = None
    approved_at: Optional[str] = None
    expires_at: Optional[str] = None
    allow_private: bool = False                # SSRF 防护例外：本地靶场需走高危审批
    # v1.1.1（D3）：IDOR 需要"用户 A 能否读到用户 B 的对象"这一步，也就需要
    # 两个身份。两套凭证都以请求头形式提供（Cookie/Authorization 均可），
    # 只有 A 时不判越权结论，最高只能给 SUSPECTED。
    # 凭证只在出口内使用，不写入证据链与报告。
    auth_headers_a: dict[str, str] = Field(default_factory=dict)
    auth_headers_b: dict[str, str] = Field(default_factory=dict)
    # v1.1.8：由第三方公开清单批量导入的目标带批次号。扫描面改由清单样本
    # 决定（不再交给爬虫），审批也按批次一次完成——两者都靠这个字段回指。
    catalog_batch_id: str = ""
    # v1.1.9：清单侧声明的 LFI 成功标记（样本 lfi_markers 或旁路标注文件汇总）。
    # 与通用系统文件特征叠加使用，未声明时为空列表，行为退回通用特征表。
    lfi_markers: list[str] = Field(default_factory=list)
    # v1.1.14：公开清单 accounts[].owns_resources 汇总的对象编号线索。
    # 只是"真实存在的对象编号"提示（含其他角色的资源），本身不构成越权证据；
    # 检测器仍须完成对象性差分与双身份对照才能确认。
    owns_resources: list[str] = Field(default_factory=list)

    @property
    def has_dual_identity(self) -> bool:
        return bool(self.auth_headers_a) and bool(self.auth_headers_b)


class FindingCandidate(BaseModel):
    id: str
    scan_id: str
    target_id: str
    vuln_type: VulnType
    endpoint: str
    parameter: str
    claim: str                                 # 检测器自述证据（ClaimOnly 级）
    detector: str
    created_at: str
    # v1.1.1：发现层给出的端点参数快照。攻击阶段必须用**这个端点和这组参数**
    # 复验，而不是目标注册时的根地址——否则子页面上的漏洞会被漏判（D1）。
    # 默认空 dict 兼容旧数据与旧调用方。
    endpoint_params: dict[str, str] = Field(default_factory=dict)
    # v1.1.0：检测阶段的原始响应摘录，供 Agent 决策上下文使用（可为空，
    # 旧检测器不填也不影响）。不放完整响应体，避免证据库膨胀。
    response_excerpt: str = ""
    response_status: int | None = None
    # v1.1.3：证据强度。默认 CONFIRMED 保持既有检测器语义；反序列化检测只能
    # 确认"端点反序列化了攻击者字节"，故标 CONDITIONAL 并按 high 计严重度。
    evidence_strength: EvidenceStrength = EvidenceStrength.CONFIRMED
    # v1.1.10：检测阶段实际命中的载荷（SQLi 等），攻击函数可据此精确重放
    # （如布尔无差异时重放已命中的 UNION 载荷做回显复核）。默认空串兼容旧数据。
    matched_payload: str = ""
    # v1.1.10：IDOR 检测阶段实际观察到 200 的对象编号（按确认顺序，首个为
    # 原对象、次个为对照对象）。探针据此选取对象，不再假设对象从 1 开始。
    object_ids: list[str] = Field(default_factory=list)
    # v1.1.14：检测阶段触发对象差异的"对照对象"编号（object_ids 里的次个）。
    # 双身份探针优先复验它，避免只测原对象而漏掉越权目标；空串兼容旧候选。
    suspect_object_id: str = ""


class AttackFunctionMeta(BaseModel):
    name: str
    vuln_type: VulnType
    risk_level: RiskLevel
    reversible: bool
    side_effects: str                          # 副作用声明（供授权层与运行期校验）
    expected_signal: str                       # 判定规则：命中即 CONFIRMED
    # v1.1.0：信号标签，供规则 Agent 按候选证据选更贴合的载荷变体。
    # 空标签表示"该类型唯一实现"，任何信号都可用。
    signal_tags: tuple[str, ...] = ()


class AttackDecision(BaseModel):
    id: str
    candidate_id: str
    function_name: str
    reason: str
    expected_result: str
    decision_source: str = "rule"              # rule / llm（M3b 接入真实 LLM 后区分）
    cache_hit: bool = False                  # LLM 决策缓存命中标记


class ApprovalRecord(BaseModel):
    id: str
    kind: ApprovalKind
    ref_id: str                                # target id 或 decision id
    action: str                                # approve / reject
    actor: str
    reason: str
    created_at: str


class AttackResult(BaseModel):
    decision_id: str
    request: HttpSpec
    response_status: int
    response_excerpt: str
    matched: bool
    # v1.1.1（D3）：证据指向漏洞但不足以"确认"时为 True（典型：单身份下的
    # 对象引用差异）。结论层据此落 SUSPECTED，而不是把疑似当已复现。
    suspected: bool = False
    executed_at: str


class EvidenceRecord(BaseModel):
    id: str
    scan_id: str
    kind: str          # scan_start/decision/approval/attack_request/attack_response/state_change/sign/budget_exceeded
    payload: dict[str, Any]
    prev_hash: str
    hash: str = ""
    created_at: str
    # 运行身份（计划书 5.2）：默认空串表示"旧版记录"，哈希计算时该字段不入链，
    # 保证升级后老证据链仍能通过 verify()。
    app_version: str = ""
    payload_ciphertext: str = ""
    payload_nonce: str = ""
    wrapped_key: str = ""
    wrapped_key_nonce: str = ""
    encryption_key_id: str = ""


class Conclusion(BaseModel):
    id: str
    candidate_id: str
    state: CandidateState
    evidence_level: EvidenceLevel
    decided_by: str                            # agent:rule / human-reject
    signature_note: str = ""
    signed_by: Optional[str] = None
    signed_at: Optional[str] = None
    created_at: str


class UserAccount(BaseModel):
    username: str
    role: Role


# v1.1.1（D3）：目标可以注册 A/B 两套身份凭证。凭证只允许出现在出站请求里，
# 一旦随证据/报告落盘就是泄漏——证据要能被第三方复核，不等于要交出密码。
SENSITIVE_HEADER_NAMES = frozenset({
    "authorization", "cookie", "set-cookie", "proxy-authorization",
    "x-api-key", "x-auth-token", "x-lab-user",
})


def mask_headers(headers: dict[str, str]) -> dict[str, str]:
    """把敏感请求头的值替换为 ***，保留键名（复核时需要知道用了哪个身份）。"""
    return {
        key: ("***" if str(key).lower() in SENSITIVE_HEADER_NAMES else value)
        for key, value in (headers or {}).items()
    }


def masked_result_payload(result: "AttackResult") -> dict:
    """落证据用的攻击结果快照：请求头先去敏。"""
    payload = result.model_dump()
    request = payload.get("request")
    if isinstance(request, dict) and isinstance(request.get("headers"), dict):
        request["headers"] = mask_headers(request["headers"])
    return payload
