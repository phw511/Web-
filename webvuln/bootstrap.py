"""组合根（composition root）：全项目唯一允许 import 所有具体实现的地方。

为什么单独抽出来：装配代码是"变化最频繁、最没有业务含义"的部分，
一旦和 `Container` 的属性赋值混在一起，就会变成一行 300 字符的"上帝装配行"——
看不出依赖方向、改一个组件要动整行、也无法在不启数据库的情况下测装配。

这里的每个 `build_*` 只做一件事、只依赖入参，因此：
- 想换传输层（真实 HTTP / Mock）→ 传 `transport`，其余不动；
- 想换预算策略（真实 / Null）→ 传 `budget`；
- 想接真实 LLM → 传 `llm_provider` 或配置 `WEBVULN_LLM_API_KEY`。
"""
from __future__ import annotations

from types import SimpleNamespace
from typing import Optional

from webvuln.agent.cache import ResilientLLMAgent
from webvuln.agent.llm_agent import DecisionLLM
from webvuln.agent.llm_config import migrate_legacy_api_key
from webvuln.agent.openai_llm import OpenAICompatibleLLM
from webvuln.agent.rule_agent import RuleAgent
from webvuln.agent.runtime_agent import RuntimeConfigAgent
from webvuln.application.evaluation_service import EvaluationService
from webvuln.application.handoff_service import HandoffService
from webvuln.application.scan_service import ScanService
from webvuln.attacker.attacks import *  # noqa: F401,F403  导入即注册白名单攻击函数
from webvuln.attacker.executor import AttackExecutor
from webvuln.authz.egress import EgressGateway
from webvuln.authz.service import AuthorizerService
from webvuln.budget import BudgetGuard
from webvuln.catalog.service import CatalogService
from webvuln.config import Settings
from webvuln.contracts.agent import DecisionAgent
from webvuln.contracts.attack import AttackRegistry, default_registry
from webvuln.contracts.budget import BudgetGuardContract
from webvuln.contracts.transport import Transport
from webvuln.db.database import Database
from webvuln.discovery.crawler import ScopeCrawler
from webvuln.discovery.null import NullDiscoverer
from webvuln.detector.auth_config import (
    CORSDetector, JWTDetector, RedirectDetector,
)
from webvuln.detector.config import ConfigExposureDetector
from webvuln.detector.engine import DetectorEngine
from webvuln.detector.idor import IDORDetector
from webvuln.detector.lfi import LFIDetector
from webvuln.detector.server_side import (
    CmdIDetector, SSRFDetector, XXEDetector,
)
from webvuln.detector.sqli import SQLiDetector
from webvuln.detector.template_deser import DeserDetector, SSTIDetector
from webvuln.detector.xss import XSSDetector
from webvuln.evidence.protection import EnvelopeEvidenceProtector
from webvuln.evidence.signer import Ed25519ConclusionSigner
from webvuln.evidence.store import FileEvidenceStore
from webvuln.infrastructure.repositories import (
    BudgetStateRepository, ConclusionRepository, EvaluationRunRepository,
    ScanRepository, TruthRepository,
)
from webvuln.infrastructure.transport import RequestsTransport
from webvuln.models.schemas import VulnType
from webvuln.report.reporter import ReporterService
from webvuln.web.security import (
    LoginAttemptService, TokenService, UserService,
)


def build_database(settings: Settings) -> Database:
    return Database(settings.db_path)


def build_transport(settings: Settings) -> Transport:
    return RequestsTransport(settings.http_timeout)


def build_budget(settings: Settings, store=None) -> BudgetGuardContract:
    return BudgetGuard(settings, store=store)


def build_evidence(settings: Settings, db: Database, protector, signer) -> FileEvidenceStore:
    return FileEvidenceStore(
        settings.evidence_dir, db, settings.app_version, protector, signer
    )


def build_agent(settings: Settings, db: Database,
                llm_provider: Optional[DecisionLLM],
                budget: Optional[BudgetGuardContract] = None) -> DecisionAgent:
    """规则 Agent 默认；`agent_mode=llm` 时必须真的能拿到 provider。

    这里刻意"配错就报错"而不是静默降级：静默降级会让
    `decision_source=llm` 的验收永远拿不到证据，还查不出原因。
    v1.1.5：预算注入 Agent，使"决策次数"按实际模型调用计（缓存命中不计）。
    """
    if settings.agent_mode != "llm":
        return RuleAgent(budget=budget)
    provider = llm_provider
    if provider is None and settings.llm_api_key:
        provider = OpenAICompatibleLLM(
            settings.llm_base_url, settings.llm_api_key, settings.llm_model,
            settings.llm_timeout_seconds, settings.llm_max_retries,
            backoff_seconds=float(settings.llm_retry_backoff_seconds),
            max_tokens=settings.llm_max_tokens,
            min_retry_remaining_seconds=float(
                settings.llm_min_retry_remaining_seconds),
        )
    if provider is None:
        raise ValueError(
            "agent_mode=llm 但未提供 DecisionLLM：请注入 provider 或配置 "
            "WEBVULN_LLM_API_KEY（拒绝静默退回规则 Agent，否则决策来源不可审计）"
        )
    return ResilientLLMAgent(provider, db, settings.llm_model,
                             settings.llm_cache_ttl_seconds, budget=budget)


def build_engine(gateway: EgressGateway,
                 allowed_types: Optional[set[str]] = None) -> DetectorEngine:
    """检测器集合是唯一需要"列举具体实现"的地方——新增检测器只改这里。

    v1.1.5：`allowed_types` 来自 `WEBVULN_VULN_SCOPE`，范围外检测器不执行
    （不消耗每样本 50 次的 HTTP 预算）。
    """
    return DetectorEngine(gateway, [
        SQLiDetector(), XSSDetector(), LFIDetector(), IDORDetector(),
        ConfigExposureDetector(),
        SSRFDetector(), CmdIDetector(), XXEDetector(),
        CORSDetector(), JWTDetector(), RedirectDetector(),
        SSTIDetector(), DeserDetector(),
    ], allowed_types=allowed_types)


def build_registry() -> AttackRegistry:
    return default_registry()


def build_components(
    settings: Settings,
    llm_provider: Optional[DecisionLLM] = None,
    transport: Optional[Transport] = None,
    budget: Optional[BudgetGuardContract] = None,
) -> SimpleNamespace:
    """按依赖方向从底向上装配：db → 出口 → 检测/执行 → 用例 → 展示。"""
    db = build_database(settings)
    protector = EnvelopeEvidenceProtector.from_settings(settings)
    signer = Ed25519ConclusionSigner.from_settings(settings)
    # v1.1.4：历史明文 LLM Key 在装配期加密迁移并清空明文列
    migrate_legacy_api_key(db, protector)
    evidence = build_evidence(settings, db, protector, signer)

    transport = transport or build_transport(settings)
    # v1.1.13：预算暂停/计数落库（墙钟时间），进程重启后仍能恢复等待审批的暂停状态
    budget = budget if budget is not None else build_budget(
        settings, store=BudgetStateRepository(db))
    gateway = EgressGateway(db, transport, budget)

    # v1.1.5：检测范围白名单（空 = 全量；未知类型直接报错，避免拼写错误静默变全量）
    vuln_scope = settings.vuln_scope_types()
    valid_types = {vt.value for vt in VulnType}
    unknown = [name for name in vuln_scope if name not in valid_types]
    if unknown:
        raise ValueError(
            f"WEBVULN_VULN_SCOPE 含未知漏洞类型: {unknown}；"
            f"可选值: {sorted(valid_types)}"
        )

    scans = ScanRepository(db)
    conclusions = ConclusionRepository(db)
    truth = TruthRepository(db)
    evaluation_runs = EvaluationRunRepository(db)

    authorizer = AuthorizerService(db)
    # v1.1.8：清单导入与批次授权。放在授权层旁边，是因为它唯一的副作用
    # 就是"替提交人登记目标 + 替审批人一次批准一批"，判定仍由 authorizer 做。
    catalog = CatalogService(db, authorizer)
    registry = build_registry()
    engine = build_engine(gateway, set(vuln_scope) or None)
    agent = RuntimeConfigAgent(
        db, settings, build_agent(settings, db, llm_provider, budget), protector,
        budget=budget,
    )
    executor = AttackExecutor(registry, gateway, evidence, budget)

    # 发现层：默认真爬虫（scope 内有界）；discovery_max_pages=0 时退化为
    # 空发现器，便于离线测试锁定扫描面，不必伪造爬虫实现。
    discoverer = (NullDiscoverer() if settings.discovery_max_pages <= 0
                  else ScopeCrawler(settings, gateway))

    handoff = HandoffService(scans, authorizer, evidence)
    scan_service = ScanService(
        scans, conclusions, authorizer, engine, agent, executor, evidence,
        registry, budget, signer, discoverer, vuln_scope=vuln_scope,
        catalog=catalog, handoff=handoff,
    )
    evaluations = EvaluationService(
        scans, conclusions, truth, evaluation_runs, vuln_scope=vuln_scope,
    )
    reporter = ReporterService(db, evaluations, vuln_scope=vuln_scope)

    return SimpleNamespace(
        settings=settings, db=db, protector=protector, signer=signer,
        evidence=evidence, transport=transport, budget=budget, gateway=gateway,
        discoverer=discoverer,
        authorizer=authorizer, registry=registry, engine=engine, agent=agent,
        executor=executor, pipeline=scan_service, evaluations=evaluations,
        reporter=reporter, scans=scans, conclusions=conclusions, truth=truth,
        evaluation_runs=evaluation_runs, catalog=catalog, handoff=handoff,
        users=UserService(db),
        tokens=TokenService(settings.jwt_secret, settings.jwt_ttl_seconds),
        login_guard=LoginAttemptService(
            db, settings.login_max_failures,
            settings.login_lockout_seconds, settings.login_failure_window_seconds,
        ),
    )
