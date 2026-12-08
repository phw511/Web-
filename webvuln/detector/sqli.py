"""SQL 注入检测器。

信号口径（与攻击函数共用 `contracts/verdict.py`，不许各写一份）：
- 错误型：响应体出现**具体的数据库报错语句**；
- 布尔型：恒真/恒假条件的响应长度差超过阈值，**且两个探测各自重放逐字节一致**。

v1.0.2 的两处变化：
1. 载荷改为带尾部闭合引号与注释符的完整形态（`' AND '1'='1' -- `）。原来的
   `' AND '1'='1` 在 `LIKE '%{input}%'` 这类拼接位置会被模板残留的 `%'` 吃掉，
   恒真恒假都返回 0 行，布尔检测形同废纸。详见 `contracts/verdict.py` 的说明。
2. 判定逻辑改为调用 `differential_verdict()`，与攻击函数同一份实现。之前两边
   各写一份阈值（20% / 15%）且都不复验，同一页面上可能给出相反判断。

基线请求在参数循环外只发一次：原来每个参数都重发，3 个参数要 12 个请求。
"""
from __future__ import annotations

from webvuln.contracts.detector import BaseDetector
from webvuln.contracts.verdict import (
    DIFF_THRESHOLD,
    ERROR_KEYWORDS,
    SQLI_ERROR_PAYLOAD,
    SQLI_FALSE_PAYLOAD,
    SQLI_TRUE_PAYLOAD,
    DiffVerdict,
    differential_verdict,
    error_keyword_verdict,
    length_ratio,
)
from webvuln.models.schemas import (
    FindingCandidate, HttpSpec, TargetRegistration, VulnType, now_iso, uid,
)

__all__ = ["SQLiDetector", "ERROR_KEYWORDS", "DIFF_THRESHOLD"]


class SQLiDetector(BaseDetector):
    name = "sqli_error_boolean_v1"
    vuln_types = (VulnType.SQLI,)

    def _probe(self, gateway, base: HttpSpec, param: str, suffix: str) -> str:
        spec = base.model_copy(update={
            "params": {**base.params, param: base.params.get(param, "") + suffix}
        })
        return gateway.send(spec).body

    def _boolean_signal(self, gateway, base: HttpSpec, param: str) -> DiffVerdict:
        """布尔型判定。差异不足阈值时不复验——省两次请求，结论不变。"""
        true_body = self._probe(gateway, base, param, SQLI_TRUE_PAYLOAD)
        false_body = self._probe(gateway, base, param, SQLI_FALSE_PAYLOAD)
        if length_ratio(true_body, false_body) <= DIFF_THRESHOLD:
            return DiffVerdict(False, "恒真/恒假响应长度差异未达阈值")

        replay_true = self._probe(gateway, base, param, SQLI_TRUE_PAYLOAD)
        replay_false = self._probe(gateway, base, param, SQLI_FALSE_PAYLOAD)
        return differential_verdict(
            true_body, false_body, replay_true, replay_false,
            label_a="恒真条件", label_b="恒假条件",
        )

    def detect(
        self,
        gateway,
        target: TargetRegistration,
        base: HttpSpec,
        scan_id: str,
    ) -> list[FindingCandidate]:
        candidates: list[FindingCandidate] = []
        params = list(base.params.keys()) or ["q"]

        try:
            baseline = gateway.send(base).body
        except Exception:
            return candidates

        for pname in params:
            try:
                error_body = self._probe(gateway, base, pname, SQLI_ERROR_PAYLOAD)
                bool_verdict = self._boolean_signal(gateway, base, pname)
            except Exception:  # 网络错误等：该参数跳过，不误报
                continue

            error_verdict = error_keyword_verdict(error_body)
            if not (error_verdict.matched or bool_verdict.matched):
                continue

            signals = []
            if error_verdict.matched:
                excerpt = error_body[:200].replace("\n", " ")
                signals.append(f"错误型信号：{error_verdict.reason}，摘录「{excerpt}」")
            if bool_verdict.matched:
                signals.append(f"布尔型信号：{bool_verdict.reason}（基线 {len(baseline)} 字节）")

            claim = f"参数「{pname}」探测异常：" + "；".join(signals)
            candidates.append(FindingCandidate(
                id=uid("cand"), scan_id=scan_id, target_id=target.id,
                vuln_type=VulnType.SQLI, endpoint=base.url, parameter=pname,
                claim=claim, detector=self.name, created_at=now_iso(),
            ))
        return candidates
