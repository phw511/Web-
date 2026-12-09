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


class EvidenceLevel(str, Enum):
    CLAIM = "ClaimOnly"
    STATIC = "Static"
    OBSERVED = "Observed"
    REPRODUCED = "Reproduced"


class CandidateState(str, Enum):
    CANDIDATE = "CANDIDATE"
    ATTACKED = "ATTACKED"
    CONFIRMED = "CONFIRMED"
    REJECTED = "REJECTED"
    INCONCLUSIVE = "INCONCLUSIVE"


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
    # v1.1.0：检测阶段的原始响应摘录，供 Agent 决策上下文使用（可为空，
    # 旧检测器不填也不影响）。不放完整响应体，避免证据库膨胀。
    response_excerpt: str = ""
    response_status: int | None = None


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
