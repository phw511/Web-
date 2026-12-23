"""SQL 注入检测器。

信号口径（与攻击函数共用 `contracts/verdict.py`，不许各写一份）：
- 错误型：响应体出现**具体的数据库报错语句**；
- 布尔型：恒真/恒假条件的响应长度差超过阈值，**且两个探测各自重放逐字节一致**。

v1.0.2 的两处变化：
1. 载荷改为带尾部闭合引号与注释符的完整形态（v1.1.10 起为 OR 语境
   `' OR '1'='1' -- `，另有两种数值/引号数值形态）。原来的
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
    SQLI_PAYLOAD_VARIANTS,
    DiffVerdict,
    differential_verdict,
    error_keyword_verdict,
    length_ratio,
    sql_control_payload,
    sqli_boolean_pairs,
    timing_verdict,
)
from webvuln.detector.failures import PROBE_FAILURES
from webvuln.models.schemas import (
    FindingCandidate, HttpSpec, TargetRegistration, VulnType, now_iso, uid,
)

__all__ = ["SQLiDetector", "ERROR_KEYWORDS", "DIFF_THRESHOLD"]


class SQLiDetector(BaseDetector):
    name = "sqli_error_boolean_v1"
    vuln_types = (VulnType.SQLI,)

    def _probe(self, gateway, base: HttpSpec, param: str, suffix: str):
        spec = base.model_copy(update={
            "params": {**base.params, param: base.params.get(param, "") + suffix}
        })
        return gateway.send(spec)

    def _boolean_signal(self, gateway, base: HttpSpec, param: str) -> DiffVerdict:
        verdict, _payload = self._boolean_signal_detail(gateway, base, param)
        return verdict

    def _boolean_signal_detail(self, gateway, base: HttpSpec, param: str
                               ) -> tuple[DiffVerdict, str]:
        """布尔型判定：按取值类型排序的三种载荷形态依次尝试，命中即停。

        返回 (判定, 命中的恒真载荷)；未命中时载荷为空串。第一种形态长度差
        未达阈值（或复验不一致）时才发下一种形态的请求，差异不足阈值时不
        复验——省两次请求。
        """
        last = DiffVerdict(False, "恒真/恒假响应长度差异未达阈值")
        for true_payload, false_payload in sqli_boolean_pairs(
                base.params.get(param, "")):
            true_body = self._probe(gateway, base, param, true_payload).body
            false_body = self._probe(gateway, base, param, false_payload).body
            if length_ratio(true_body, false_body) <= DIFF_THRESHOLD:
                continue

            replay_true = self._probe(gateway, base, param, true_payload).body
            replay_false = self._probe(gateway, base, param, false_payload).body
            last = differential_verdict(
                true_body, false_body, replay_true, replay_false,
                label_a="恒真条件", label_b="恒假条件",
            )
            if last.matched:
                return last, true_payload
        return last, ""

    @staticmethod
    def _control_payload(payload: str) -> str:
        """与探测载荷等长的惰性对照（口径单点定义在 contracts/verdict.py）。"""
        return sql_control_payload(payload)

    def _supplementary_signal(self, gateway, base: HttpSpec, param: str,
                             baseline_resp) -> str:
        reason, _payload = self._supplementary_detail(
            gateway, base, param, baseline_resp)
        return reason

    def _supplementary_detail(self, gateway, base: HttpSpec, param: str,
                              baseline_resp) -> tuple[str, str]:
        """补充载荷（联合/堆叠/时间）判定，返回 (信号说明, 命中的载荷)。"""
        for tag, payload, desc in SQLI_PAYLOAD_VARIANTS[2:]:
            try:
                probe = self._probe(gateway, base, param, payload)
                replay = self._probe(gateway, base, param, payload)
            except PROBE_FAILURES:
                continue
            if probe.body != replay.body:
                continue           # 页面自身不稳定，差异不可信

            if tag == "时间":
                # 时间型只看耗时：长度变化与"注入成功"没有因果关系（D5）。
                verdict = timing_verdict(
                    int(getattr(baseline_resp, "elapsed_ms", 0) or 0),
                    int(getattr(probe, "elapsed_ms", 0) or 0),
                    int(getattr(replay, "elapsed_ms", 0) or 0),
                )
                if verdict.matched:
                    return f"{tag}型信号：{desc}；{verdict.reason}", payload
                continue

            control = self._control_payload(payload)
            try:
                ctrl = self._probe(gateway, base, param, control)
                ctrl_replay = self._probe(gateway, base, param, control)
            except PROBE_FAILURES:
                continue
            if ctrl.body != ctrl_replay.body:
                continue
            verdict = differential_verdict(
                probe.body, ctrl.body, replay.body, ctrl_replay.body,
                label_a=f"{tag}载荷", label_b="等长对照",
            )
            if verdict.matched:
                return f"{tag}型信号：{desc}；{verdict.reason}", payload
        return "", ""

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
            baseline_resp = gateway.send(base)
            baseline = baseline_resp.body
            baseline_replay = gateway.send(base).body
        except PROBE_FAILURES:
            return candidates
        # 动态页面（时间戳/CSRF token）上基线自己都在变，任何"载荷 vs 基线"
        # 的长度差都是噪声。严格重放口径：基线必须先自证稳定。
        baseline_stable = (baseline == baseline_replay)

        for pname in params:
            signals: list[str] = []
            error_excerpt = ""
            status = 200
            matched_payload = ""
            try:
                # v1.1.0：遍历载荷库，但仍是"每参数最多一个候选"。
                # 错误型/布尔型沿用原判定（严格重放），联合/堆叠/时间型
                # 只有在错误型与布尔型都未命中时才补充探测，避免重复候选。
                error_body = self._probe(gateway, base, pname,
                                         SQLI_PAYLOAD_VARIANTS[0][1]).body
                error_verdict = error_keyword_verdict(error_body)
                bool_verdict, bool_payload = self._boolean_signal_detail(
                    gateway, base, pname)

                if error_verdict.matched:
                    error_excerpt = error_body[:200].replace("\n", " ")
                    signals.append(
                        f"错误型信号：{error_verdict.reason}，摘录「{error_excerpt}」")
                    status = 500
                    matched_payload = SQLI_PAYLOAD_VARIANTS[0][1]
                if bool_verdict.matched:
                    signals.append(
                        f"布尔型信号：{bool_verdict.reason}（基线 {len(baseline)} 字节）")
                    if not matched_payload:
                        matched_payload = bool_payload

                if not signals and baseline_stable:
                    # 补充载荷：联合/堆叠与等长对照比较，时间型只看耗时。
                    # 判据仍是严格复验 + DIFF_THRESHOLD，不引入宽松阈值。
                    extra, extra_payload = self._supplementary_detail(
                        gateway, base, pname, baseline_resp)
                    if extra:
                        signals.append(extra)
                        matched_payload = extra_payload
            except PROBE_FAILURES:  # 网络错误等：该参数跳过，不误报
                continue

            if not signals:
                continue

            claim = f"参数「{pname}」探测异常：" + "；".join(signals)
            candidates.append(FindingCandidate(
                id=uid("cand"), scan_id=scan_id, target_id=target.id,
                vuln_type=VulnType.SQLI, endpoint=base.url, parameter=pname,
                endpoint_params=dict(base.params),
                claim=claim, detector=self.name, created_at=now_iso(),
                response_excerpt=error_excerpt[:400] or signals[0][:400],
                response_status=status,
                # v1.1.10：记录检测阶段实际命中的载荷，布尔无差异时攻击
                # 函数可精确重放（尤其是 UNION 回显复核），不必盲猜。
                matched_payload=matched_payload,
            ))
        return candidates
