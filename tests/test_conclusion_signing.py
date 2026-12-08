"""结论签名（Ed25519）的边界测试。

签名是"防抵赖"的最后一道：结论被改一个字、载荷被换一份、签名被截断，
都必须验签失败。这里同时覆盖"签什么"的唯一性——应用层与证据层
必须用同一个 `build_conclusion_payload`，否则会出现"签了但验不过"。
"""
from __future__ import annotations

import pytest

from webvuln.contracts.authz import AuthorizationError
from webvuln.contracts.signing import build_conclusion_payload
from webvuln.evidence.keygen import generate_signing_keypair
from webvuln.evidence.signer import Ed25519ConclusionSigner
from webvuln.models.schemas import Role

ROW = {
    "id": "con-1", "candidate_id": "cand-1", "state": "CONFIRMED",
    "evidence_level": "Reproduced", "decided_by": "agent:rule",
}


def _signer() -> Ed25519ConclusionSigner:
    private_key, public_key = generate_signing_keypair()
    return Ed25519ConclusionSigner(private_key, public_key, "test-v1")


def test_sign_and_verify_roundtrip():
    signer = _signer()
    payload = build_conclusion_payload(ROW, "sig1", "证据链完整", "2026-12-08T00:00:00Z")
    signed = signer.sign_payload(payload)
    assert signed["key_id"] == "test-v1"
    assert signer.verify_payload(payload, signed["signature"], signed["payload_hash"])


def test_tampered_payload_fails_verification():
    signer = _signer()
    payload = build_conclusion_payload(ROW, "sig1", "证据链完整", "2026-12-08T00:00:00Z")
    signed = signer.sign_payload(payload)
    tampered = dict(payload, state="REJECTED")
    assert signer.verify_payload(tampered, signed["signature"], signed["payload_hash"]) is False


def test_declared_hash_mismatch_fails():
    signer = _signer()
    payload = build_conclusion_payload(ROW, "sig1", "ok", "2026-12-08T00:00:00Z")
    signed = signer.sign_payload(payload)
    assert signer.verify_payload(payload, signed["signature"], "0" * 64) is False


def test_signature_from_other_key_fails():
    payload = build_conclusion_payload(ROW, "sig1", "ok", "2026-12-08T00:00:00Z")
    signed = _signer().sign_payload(payload)
    assert _signer().verify_payload(payload, signed["signature"]) is False


def test_cannot_sign_without_private_key():
    _, public_key = generate_signing_keypair()
    verify_only = Ed25519ConclusionSigner("", public_key, "pub-only")
    assert verify_only.can_sign is False
    with pytest.raises(Exception):
        verify_only.sign_payload({"a": 1})


def test_manifest_reports_invalid_signature_after_tamper(container, approved_target):
    """端到端：签署后 manifest 验签通过；改掉库里的签名则必须报无效。"""
    private_key, public_key = generate_signing_keypair()
    container.pipeline.signer = Ed25519ConclusionSigner(private_key, public_key, "test-v1")
    container.evidence.signer = container.pipeline.signer

    result = container.pipeline.run_scan(approved_target.id, "sub1")
    conclusion = container.conclusions.list(result["scan_id"])[0]
    container.pipeline.sign_conclusion("sig1", conclusion["id"], "证据链完整")

    manifest = container.evidence.manifest()
    assert manifest["protection"]["signing_enabled"] is True
    assert manifest["signatures_valid"] is True
    assert manifest["signatures"][0]["valid"] is True

    container.db.execute("UPDATE conclusions SET signature=? WHERE id=?",
                         ("forged-signature", conclusion["id"]))
    assert container.evidence.manifest()["signatures_valid"] is False


def test_inconclusive_cannot_be_signed(container):
    """INCONCLUSIVE 表示证据不足，签署它等于给"没查清"背书，必须拒绝。

    用只暴露 LFI（中危）的传输层构造确定场景：中危不自动执行 → 人工否决 →
    INCONCLUSIVE → 签署必须被拒。
    """
    from webvuln.models.schemas import ResponseSnapshot

    class LfiOnlyTransport:
        def send(self, spec):
            if "../../../../etc/passwd" in spec.params.get("q", ""):
                return ResponseSnapshot(status_code=200,
                                        body="root:x:0:0:root:/root:/bin/bash\n")
            return ResponseSnapshot(status_code=200, body="Welcome. page rendered.")

    container.gateway.transport = LfiOnlyTransport()
    registration = container.authorizer.submit_target(
        "sub1", "http://lfi.example.com", ["/"], {"q": "home"}, "LFI 靶场")
    container.authorizer.approve_target("app1", registration.id, "授权材料齐全")
    result = container.pipeline.run_scan(registration.id, "sub1")
    assert result["pending_approval"] == 1     # 中危不自动执行

    decision = container.db.one(
        "SELECT id FROM decisions WHERE risk_level='medium'")
    conclusion = container.pipeline.execute_approved(
        "app1", decision["id"], "reject", "暂不验证")
    assert conclusion.state.value == "INCONCLUSIVE"
    with pytest.raises(AuthorizationError):
        container.pipeline.sign_conclusion("sig1", conclusion.id, "想签但证据不足")
