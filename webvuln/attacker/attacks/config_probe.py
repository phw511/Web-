"""config_exposure_probe：敏感文件暴露验证型攻击函数（低危，Agent 可自动放行）。

v1.0.1 的 bug（已实测）：判据里含 `"="`，于是**任何返回 200 的 HTML 页面**
都判 matched=True —— 因为每个页面都有 `class="x"`、`href="/y"`。而 `matched`
直接决定结论是 CONFIRMED（"已复现"），所以一个完全正常的站点会被打上
"配置暴露"的确定结论。这比检测器误报严重一档：误报只是候选，这个是结论。

现在的判据：按请求路径选一组"只在该文件里才会出现"的特征短语
（见 `contracts/verdict.py` 的 `CONFIG_SIGNATURES`），命中才算暴露。
`=`、`<`、`/` 这类通用语法字符一律不作证据。
"""
from __future__ import annotations

from urllib.parse import urlparse

from webvuln.contracts.attack import AttackFunction, register_attack
from webvuln.contracts.verdict import config_signatures_for, content_verdict
from webvuln.models.schemas import (
    AttackFunctionMeta, AttackResult, FindingCandidate, HttpSpec, RiskLevel,
    VulnType, now_iso,
)


@register_attack
class ConfigExposureProbe(AttackFunction):
    meta = AttackFunctionMeta(
        name="config_exposure_probe",
        vuln_type=VulnType.CONFIG,
        risk_level=RiskLevel.LOW,
        reversible=True,
        side_effects="仅 1 次只读 GET 请求",
        expected_signal="敏感路径返回 200，且响应体命中该文件特有的内容特征",
    )

    def execute(self, gateway, candidate: FindingCandidate, base: HttpSpec,
                decision_id: str) -> AttackResult:
        spec = HttpSpec(method="GET", url=candidate.endpoint)
        resp = gateway.send_attack(spec)

        path = urlparse(candidate.endpoint).path or "/"
        markers = config_signatures_for(path)
        verdict = content_verdict(resp.body, markers, label=f"路径 {path} 响应")
        matched = resp.status_code == 200 and verdict.matched

        note = verdict.reason
        if resp.status_code != 200:
            note = f"路径返回 {resp.status_code}，不构成暴露"

        return AttackResult(
            decision_id=decision_id,
            request=spec,
            response_status=resp.status_code,
            response_excerpt=(f"[判定] {note}\n" + resp.body[:340]),
            matched=matched,
            executed_at=now_iso(),
        )


DIRECTORY_LISTING_MARKERS = (
    "index of /",
    "directory listing for",
    "directory listing of",
    "<title>directory listing",
)


@register_attack
class ConfigDirectoryListingProbe(AttackFunction):
    """配置暴露的目录列表变体（v1.1.5）：检查候选路径所在目录是否可列举。

    与 `config_exposure_probe`（按文件内容特征判暴露）互补。目录列表 200
    且出现 `Index of /` 等特征即命中；靶场对 `/.git/` 返回 404，不会误报。
    """

    meta = AttackFunctionMeta(
        name="config_directory_listing_probe",
        vuln_type=VulnType.CONFIG,
        risk_level=RiskLevel.LOW,
        reversible=True,
        side_effects="1 次只读 GET 请求，检查候选路径所在目录是否开启列表",
        expected_signal="目录响应 200 且出现 Index of / 等目录列表特征",
        signal_tags=("目录列表", "directory_listing", "index of"),
    )

    def execute(self, gateway, candidate: FindingCandidate, base: HttpSpec,
                decision_id: str) -> AttackResult:
        parsed = urlparse(candidate.endpoint)
        path = parsed.path or "/"
        parent = path.rsplit("/", 1)[0] + "/"
        url = (f"{parsed.scheme}://{parsed.netloc}{parent}"
               if parsed.scheme and parsed.netloc else candidate.endpoint)
        spec = HttpSpec(method="GET", url=url)
        resp = gateway.send_attack(spec)
        verdict = content_verdict(
            resp.body, DIRECTORY_LISTING_MARKERS, label=f"目录 {parent} 响应",
        )
        matched = resp.status_code == 200 and verdict.matched
        note = verdict.reason if resp.status_code == 200 else (
            f"目录返回 {resp.status_code}，不构成目录列表暴露")
        return AttackResult(
            decision_id=decision_id,
            request=spec,
            response_status=resp.status_code,
            response_excerpt=(f"[判定] {note}\n" + resp.body[:340]),
            matched=matched,
            executed_at=now_iso(),
        )
