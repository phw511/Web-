"""离线靶场端到端评测：起靶场 → 授权 → 扫描 → 人工放行中危 → 对真值算指标。

这条链路的意义：它把"平台自己说发现了什么"与"靶场源码里到底有什么"对齐，
因此产出的 FN/TN 是**可复现的真数字**，而不是 `null`，也不是拿结论反推出来的 0。

全过程只访问 127.0.0.1，不联网、不需要 Docker。

`with_crypto=True` 时额外验证两条"增强项"：
- 证据信封加密（AES-256-GCM）：链上只留密文，读回需主密钥；
- 结论签名（Ed25519）：签署后 manifest 能独立验签，改一个字节就失效。
演示用密钥会写到 `out_dir/demo-keys.json` 并标注 demo-only。
"""
from __future__ import annotations

import json
import os

from webvuln.config import Settings
from webvuln.container import Container
from webvuln.evidence.keygen import generate_evidence_master_key, generate_signing_keypair
from webvuln.lab.target import LabServer
from webvuln.lab.truth import BASE_PARAMS, BENCHMARK, EXPECTED, write_truth_file
from webvuln.models.schemas import CandidateState

LAB_SUBMITTER = "lab-submitter"
LAB_APPROVER = "lab-approver"
LAB_SIGNER = "lab-signer"

# v1.1.1（D3）：越权判定需要两个身份。靶场用请求头模拟 alice / bob。
# 只配一个身份时，IDOR 最高只能判"疑似"——那是诚实的结果，但靶场评测要
# 验证"双身份能确认"，所以这里显式注册两套凭证。
LAB_IDENTITY_A = {"X-Lab-User": "alice"}
LAB_IDENTITY_B = {"X-Lab-User": "bob"}


def run_lab_evaluation(out_dir: str, db_path: str | None = None,
                       with_crypto: bool = False) -> dict:
    os.makedirs(out_dir, exist_ok=True)
    db_path = db_path or os.path.join(out_dir, "lab.db")
    evidence_dir = os.path.join(out_dir, "evidence")

    # v1.1.5：离线靶场是"5 类漏洞 × 5 个参数"的回归基准（实测约 214 次 HTTP），
    # 不是跨组对照的正式样本（每样本 50 次、全阶段计入，见规则 v3.0 §4.2）。
    # 若不显式放宽，检测阶段就会在 50 次上限处停扫，靶场回归失去意义；
    # 因此这里为靶场基准单独配置请求上限，并在报告的生效范围里如实体现。
    settings = Settings(db_path=db_path, evidence_dir=evidence_dir,
                        max_attack_requests_per_target=400)
    key_file = None
    if with_crypto:
        settings, key_file = _with_demo_keys(settings, out_dir)

    with LabServer() as lab:
        container = Container(settings)

        # 双人审批：提交人与审批人分离，回环地址显式 allow_private
        registration = container.authorizer.submit_target(
            LAB_SUBMITTER, lab.url, ["/"], dict(BASE_PARAMS),
            "离线靶场评测：真值由 lab/target.py 源码给出", allow_private=True,
            auth_headers_a=dict(LAB_IDENTITY_A),
            auth_headers_b=dict(LAB_IDENTITY_B),
        )
        container.authorizer.approve_target(
            LAB_APPROVER, registration.id, "离线靶场，允许回环地址", allow_private=True,
        )

        scan = container.pipeline.run_scan(registration.id, LAB_SUBMITTER)
        scan_id = scan["scan_id"]

        approved = _approve_pending(container, scan_id)
        signed = _sign_conclusions(container, scan_id) if with_crypto else []

    truth_path = write_truth_file(os.path.join(out_dir, "truth-set-lab.json"))
    container.evaluations.load_truth_file(truth_path, BENCHMARK)
    evaluation = container.evaluations.evaluate(scan_id, BENCHMARK)

    report = container.reporter.summary(scan_id)
    manifest = container.evidence.manifest()
    replay = container.pipeline.replay(scan_id)

    outputs = {
        "report_md": os.path.join(out_dir, "report.md"),
        "report_json": os.path.join(out_dir, "report.json"),
        "manifest": os.path.join(out_dir, "manifest.json"),
        "truth": truth_path,
    }
    if key_file:
        outputs["demo_keys"] = key_file
    with open(outputs["report_md"], "w", encoding="utf-8") as handle:
        handle.write(container.reporter.render(scan_id, "md"))
    with open(outputs["report_json"], "w", encoding="utf-8") as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2)
    with open(outputs["manifest"], "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, ensure_ascii=False, indent=2)

    metrics = evaluation["metrics"]
    expected_match = all(metrics[key] == value for key, value in EXPECTED.items())
    return {
        "scan": scan,
        "scan_id": scan_id,
        "target_id": registration.id,
        "lab_url": lab.url,
        "approved_by_human": approved,
        "signed": signed,
        "evaluation": evaluation,
        "metrics": metrics,
        "expected": EXPECTED,
        "expected_match": expected_match,
        "report": report,
        "manifest": manifest,
        "replay": replay,
        "outputs": outputs,
    }


def _with_demo_keys(settings: Settings, out_dir: str) -> tuple[Settings, str]:
    """生成演示用密钥并写盘（demo-only），返回带密钥的 Settings 与密钥文件路径。"""
    master_keys = generate_evidence_master_key(settings.evidence_active_key_id)
    private_key, public_key = generate_signing_keypair()
    settings.evidence_master_keys_json = master_keys
    settings.signing_private_key = private_key
    settings.signing_public_key = public_key

    key_file = os.path.join(out_dir, "demo-keys.json")
    with open(key_file, "w", encoding="utf-8") as handle:
        json.dump({
            "warning": "仅用于本地离线演示，禁止用于任何真实环境",
            "WEBVULN_EVIDENCE_MASTER_KEYS": master_keys,
            "WEBVULN_SIGNING_PRIVATE_KEY": private_key,
            "WEBVULN_SIGNING_PUBLIC_KEY": public_key,
        }, handle, ensure_ascii=False, indent=2)
    return settings, key_file


def _approve_pending(container: Container, scan_id: str) -> list[str]:
    """以审批人身份放行本次扫描的中危决策（离线靶场专用，理由写进证据链）。

    真实使用中这一步必须由人来做；这里自动化是为了让"一键评测"可复现，
    因此理由里显式写明是靶场场景，避免被误读为"平台会自动放行中危"。
    """
    approved: list[str] = []
    for decision in container.scans.pending_decisions():
        if decision["scan_id"] != scan_id:
            continue
        container.pipeline.execute_approved(
            LAB_APPROVER, decision["decision_id"], "approve",
            "离线靶场评测：中危验证函数在本地回环靶场放行，用于产生真值指标",
            actor_role="approver",
        )
        approved.append(decision["decision_id"])
    return approved


def _sign_conclusions(container: Container, scan_id: str) -> list[str]:
    """签署本次扫描的 CONFIRMED/REJECTED 结论（靶场演示用签名人身份）。"""
    signed: list[str] = []
    for conclusion in container.conclusions.list(scan_id):
        if conclusion["state"] not in (CandidateState.CONFIRMED.value,
                                       CandidateState.REJECTED.value):
            continue
        container.pipeline.sign_conclusion(
            LAB_SIGNER, conclusion["id"],
            "离线靶场评测：结论由攻击复验产生，证据链已校验",
        )
        signed.append(conclusion["id"])
    return signed
