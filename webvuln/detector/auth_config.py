"""认证配置类检测器：CORS / JWT / 开放重定向（v1.1.0）。

与服务端类不同，这里的证据主要在**响应头**：
- CORS：带 Origin 请求后，Access-Control-Allow-Origin 回显该 Origin 且
  未限制白名单 → 任意站点可读受保护数据；
- 开放重定向：带外部 URL 参数后，Location 指向该外部 URL；
- JWT：提交 alg=none 的令牌仍被接受并升权 → 签名校验缺失。

判定仍集中在 verdict.py（content_verdict 对头+体拼接后的文本），
不在此模块另写判据。
"""
from __future__ import annotations

import json

from webvuln.contracts.detector import BaseDetector
from webvuln.contracts.verdict import (
    CORS_MARKERS, JWT_MARKERS, content_verdict, is_merely_reflected,
)
from webvuln.detector.failures import PROBE_FAILURES
from webvuln.models.schemas import (
    FindingCandidate, HttpSpec, TargetRegistration, VulnType, now_iso, uid,
)

CORS_ORIGIN = "https://evil.example"
REDIRECT_TARGET = "https://evil.example/phish"
JWT_NONE_TOKEN = json.dumps(
    {"alg": "none", "typ": "JWT"}, separators=(",", ":")
) + "." + json.dumps(
    {"sub": "attacker", "role": "admin"}, separators=(",", ":")
) + "."


def _header_text(resp) -> str:
    headers = getattr(resp, "headers", {}) or {}
    return "\n".join(f"{k.lower()}: {v}" for k, v in headers.items()) + "\n" + \
        (getattr(resp, "body", "") or "")


class CORSDetector(BaseDetector):
    name = "cors_wildcard_reflect_v1"
    vuln_types = (VulnType.CORS,)

    def detect(self, gateway, target, base, scan_id) -> list[FindingCandidate]:
        out = []
        spec = base.model_copy(update={
            "headers": {**base.headers, "Origin": CORS_ORIGIN}
        })
        try:
            resp = gateway.send(spec)
        except PROBE_FAILURES:
            return out
        text = _header_text(resp)
        verdict = content_verdict(text, CORS_MARKERS, label="CORS 响应")
        if not verdict.matched or CORS_ORIGIN.lower() not in text.lower():
            return out          # 有 CORS 头但未回显攻击 Origin → 不是漏洞
        out.append(FindingCandidate(
            id=uid("cand"), scan_id=scan_id, target_id=target.id,
            vuln_type=VulnType.CORS, endpoint=base.url, parameter="Origin",
            endpoint_params=dict(base.params),
            claim=f"请求携带 Origin={CORS_ORIGIN} 后，{verdict.reason}且回显该来源",
            detector=self.name, created_at=now_iso(),
            response_excerpt=text[:400].replace("\n", " "),
            response_status=resp.status_code,
        ))
        return out


class RedirectDetector(BaseDetector):
    name = "open_redirect_v1"
    vuln_types = (VulnType.REDIRECT,)

    def detect(self, gateway, target, base, scan_id) -> list[FindingCandidate]:
        out = []
        params = list(base.params.keys()) or ["url"]
        for pname in params:
            spec = base.model_copy(update={
                "params": {**base.params, pname: REDIRECT_TARGET}
            })
            try:
                resp = gateway.send(spec)
            except PROBE_FAILURES:
                continue
            # 开放重定向的证据就是 Location 头指向攻击者 URL —— 这不是
            # "载荷被回显"，而是服务端真的拿它做了跳转目标，不能套用
            # is_merely_reflected（那只适用于"把参数内容打印出来"的场景）。
            headers = getattr(resp, "headers", {}) or {}
            location = next((v for k, v in headers.items()
                             if k.lower() == "location"), "")
            # 证据 = Location 值指向外部域名（这里不再有 "location:" 前缀，
            # 故直接用域名特征，而不是 REDIRECT_MARKERS 的头文本特征）。
            if (not location.lower().startswith(("http://", "https://"))
                    or "evil.example" not in location.lower()):
                continue
            from webvuln.contracts.verdict import DiffVerdict
            verdict = DiffVerdict(
                True, f"Location 指向外部域名 {location[:80]}")
            text = _header_text(resp)
            out.append(FindingCandidate(
                id=uid("cand"), scan_id=scan_id, target_id=target.id,
                vuln_type=VulnType.REDIRECT, endpoint=base.url, parameter=pname,
                endpoint_params=dict(base.params),
                claim=f"参数「{pname}」注入外部地址后，{verdict.reason}且指向攻击域名",
                detector=self.name, created_at=now_iso(),
                response_excerpt=text[:400].replace("\n", " "),
                response_status=resp.status_code,
            ))
            break
        return out


class JWTDetector(BaseDetector):
    name = "jwt_alg_none_v1"
    vuln_types = (VulnType.JWT,)

    def detect(self, gateway, target, base, scan_id) -> list[FindingCandidate]:
        out = []
        params = list(base.params.keys()) or ["token"]
        for pname in params:
            spec = base.model_copy(update={
                "params": {**base.params, pname: JWT_NONE_TOKEN}
            })
            try:
                resp = gateway.send(spec)
            except PROBE_FAILURES:
                continue
            text = _header_text(resp)
            if is_merely_reflected(text, JWT_NONE_TOKEN):
                continue          # 令牌只是被回显（可能还被 HTML 转义），不是被接受
            verdict = content_verdict(text, JWT_MARKERS, label="JWT 响应",
                                      echoed=(JWT_NONE_TOKEN,))
            if not verdict.matched:
                continue
            out.append(FindingCandidate(
                id=uid("cand"), scan_id=scan_id, target_id=target.id,
                vuln_type=VulnType.JWT, endpoint=base.url, parameter=pname,
                endpoint_params=dict(base.params),
                claim=f"参数「{pname}」提交 alg=none 令牌后，{verdict.reason}",
                detector=self.name, created_at=now_iso(),
                response_excerpt=text[:400].replace("\n", " "),
                response_status=resp.status_code,
            ))
            break
        return out
