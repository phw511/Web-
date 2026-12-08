"""IDOR 检测器：相邻对象引用的响应差异。

判定与 SQLi 布尔型共用 `contracts/verdict.py` 的同一份实现（v1.0.2 之前这里是
独立的 15% 阈值且不复验，与检测器/攻击函数三处口径各不相同）。

页面本身不稳定时直接放弃：IDOR 的证据是"换个对象拿到不同内容"，如果原对象
自己每次返回都不一样，这个差异就没有任何信息量。
"""
from __future__ import annotations

from webvuln.contracts.detector import BaseDetector
from webvuln.contracts.verdict import differential_verdict
from webvuln.models.schemas import FindingCandidate, VulnType, now_iso, uid

# 参数名提示词：出现这些词说明它可能是对象引用，值得换值试一次。
HINTS = ("id", "user", "uid", "account", "order", "doc", "file", "record")


class IDORDetector(BaseDetector):
    name = "idor_object_reference_v1"
    vuln_types = (VulnType.IDOR,)

    @staticmethod
    def alt(value: str) -> str | None:
        """给出一个"相邻对象"的取值；无法推断时返回 None（不探测）。"""
        if value.isdigit():
            return str(int(value) + 1)
        if any(hint in value.lower() for hint in HINTS):
            return "1" if value != "1" else "2"
        return None

    def detect(self, gateway, target, base, scan_id) -> list[FindingCandidate]:
        out: list[FindingCandidate] = []
        probes = [(k, self.alt(v)) for k, v in base.params.items()]
        probes = [(k, alt) for k, alt in probes if alt]
        if not probes:
            return out

        try:
            baseline = gateway.send(base)
            baseline_replay = gateway.send(base)
        except Exception:
            return out
        if baseline.status_code != 200:
            return out

        for param, alt in probes:
            spec = base.model_copy(update={"params": {**base.params, param: alt}})
            try:
                other = gateway.send(spec)
                other_replay = gateway.send(spec)
            except Exception:
                continue
            if other.status_code != 200:
                continue

            verdict = differential_verdict(
                baseline.body, other.body,
                baseline_replay.body, other_replay.body,
                label_a="原对象", label_b=f"相邻对象({param}={alt})",
            )
            if not verdict.matched:
                continue

            out.append(FindingCandidate(
                id=uid("cand"), scan_id=scan_id, target_id=target.id,
                vuln_type=VulnType.IDOR, endpoint=base.url, parameter=param,
                claim=f"参数「{param}」疑似对象引用：{verdict.reason}",
                detector=self.name, created_at=now_iso(),
            ))
        return out
