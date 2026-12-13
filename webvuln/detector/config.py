"""敏感文件暴露检测器：静态路径探测。

v1.0.2 变化：特征表从本模块移到 `contracts/verdict.py`，与攻击函数共用同一份。
原来这里 `/.env` 的判据是 `"="` —— 只要目标对未知路径返回 200 的自定义错误页
（页面上必然有 `class="x"` 这类属性），就会被判成 .env 泄露。攻击函数那侧更糟：
判据里 `"="` 没有状态码之外的任何约束，任何 200 页面都命中。
"""
from __future__ import annotations

from urllib.parse import urljoin

from webvuln.contracts.detector import BaseDetector
from webvuln.contracts.verdict import (
    CONFIG_EXTRA_PATHS, config_signatures_for, content_verdict, path_signatures_for,
)
from webvuln.detector.failures import PROBE_FAILURES
from webvuln.models.schemas import FindingCandidate, HttpSpec, VulnType, now_iso, uid

# 探测的静态路径。真值表里对这些路径的负样本必须返回 404 或"200 但不含特征"，
# 否则 TN 是虚的（检测器根本没探到，谈不上"正确地没报"）。
PROBE_PATHS = (
    "/.git/HEAD",
    "/.svn/entries",
    "/.env",
    "/config.php~",
    "/.DS_Store",
    "/server-status",
)


class ConfigExposureDetector(BaseDetector):
    name = "config_exposure_static_v1"
    vuln_types = (VulnType.CONFIG,)

    def detect(self, gateway, target, base, scan_id) -> list[FindingCandidate]:
        out: list[FindingCandidate] = []
        # v1.1.0：v1 路径保持原顺序（真值集依赖），扩展路径追加在后。
        for path in PROBE_PATHS + CONFIG_EXTRA_PATHS:
            spec = HttpSpec(url=urljoin(base.url.rstrip("/") + "/", path.lstrip("/")))
            try:
                resp = gateway.send(spec)
            except PROBE_FAILURES:
                continue
            if resp.status_code != 200:
                continue

            markers = (config_signatures_for(path) if path in PROBE_PATHS
                       else path_signatures_for(path))
            verdict = content_verdict(resp.body, markers, label=f"路径 {path} 响应")
            if not verdict.matched:
                continue

            out.append(FindingCandidate(
                id=uid("cand"), scan_id=scan_id, target_id=target.id,
                vuln_type=VulnType.CONFIG, endpoint=spec.url, parameter=path,
                endpoint_params={},
                claim=f"路径 {path} 返回 200，{verdict.reason}",
                detector=self.name, created_at=now_iso(),
            ))
        return out
