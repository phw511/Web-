"""服务端类检测器：SSRF / 命令注入 / XXE（v1.1.0）。

三类共用一个模块是刻意的：它们的探测形态都是"在参数里放一个会触发
服务端副作用的载荷，看响应是否泄露内部资源"，判定共用 verdict.py 的
content_verdict（特征短语），参数化后不需要三份几乎相同的代码。

- SSRF：注入内网地址与云元数据地址，响应出现内部资源特征即报；
- 命令注入：注入命令分隔符 + 只读命令，响应出现命令输出特征即报；
- XXE：注入外部实体声明，响应出现文件/实体特征即报。

所有载荷都是只读探测（不写文件、不删数据），风险等级由攻击函数声明。
"""
from __future__ import annotations

from webvuln.contracts.detector import BaseDetector
from webvuln.contracts.verdict import (
    CMDI_MARKERS, SSRF_MARKERS, XXE_MARKERS, content_verdict,
)
from webvuln.detector.failures import PROBE_FAILURES
from webvuln.models.schemas import (
    FindingCandidate, HttpSpec, TargetRegistration, VulnType, now_iso, uid,
)

SSRF_PAYLOADS = ("http://169.254.169.254/latest/meta-data/",
                 "http://127.0.0.1:8080/admin")
CMDI_PAYLOADS = ("; id", "| id", "&& id")
XXE_PAYLOAD = ('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM '
               '"file:///etc/passwd">]><x>&e;</x>')


class _SideEffectDetector(BaseDetector):
    vuln_type = None
    detector_name = ""
    payloads: tuple[str, ...] = ()
    markers: tuple[str, ...] = ()

    def detect(self, gateway, target: TargetRegistration,
               base: HttpSpec, scan_id: str) -> list[FindingCandidate]:
        out: list[FindingCandidate] = []
        params = list(base.params.keys()) or ["url"]
        for pname in params:
            for payload in self.payloads:
                spec = base.model_copy(update={
                    "params": {**base.params, pname: payload}
                })
                try:
                    resp = gateway.send(spec)
                except PROBE_FAILURES:
                    continue
                # 载荷原文/转义形态会先从响应中剔除：`file:///etc/passwd` 这类
                # 特征词本身就在载荷里，不剔除等于拿载荷自证（D2）。
                verdict = content_verdict(resp.body, self.markers,
                                          label=f"{self.vuln_type.value} 探测响应",
                                          echoed=(payload,))
                if not verdict.matched:
                    continue
                out.append(FindingCandidate(
                    id=uid("cand"), scan_id=scan_id, target_id=target.id,
                    vuln_type=self.vuln_type, endpoint=base.url, parameter=pname,
                    endpoint_params=dict(base.params),
                    claim=f"参数「{pname}」注入「{payload[:60]}」后，{verdict.reason}",
                    detector=self.detector_name, created_at=now_iso(),
                    response_excerpt=resp.body[:400].replace("\n", " "),
                    response_status=resp.status_code,
                ))
                break          # 每参数一个候选
        return out


class SSRFDetector(_SideEffectDetector):
    name = "ssrf_internal_resource_v1"
    vuln_types = (VulnType.SSRF,)
    vuln_type = VulnType.SSRF
    detector_name = name
    payloads = SSRF_PAYLOADS
    markers = SSRF_MARKERS


class CmdIDetector(_SideEffectDetector):
    name = "cmdi_readonly_command_v1"
    vuln_types = (VulnType.CMDI,)
    vuln_type = VulnType.CMDI
    detector_name = name
    payloads = CMDI_PAYLOADS
    markers = CMDI_MARKERS


class XXEDetector(_SideEffectDetector):
    name = "xxe_external_entity_v1"
    vuln_types = (VulnType.XXE,)
    vuln_type = VulnType.XXE
    detector_name = name
    payloads = (XXE_PAYLOAD,)
    markers = XXE_MARKERS
