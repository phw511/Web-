"""idor_read_probe：对象引用越权验证型攻击函数（低危，Agent 可自动放行）。

## v1.1.1（D3）的判据

v1.0.2 的判据是"换一个对象 id 后响应内容不同且可复现"——这与检测器共用同一个
差异判定函数，等于**用自己的猜测确认自己的猜测**：单身份下任何带 id 的公开目录
（商品页、文档页）都会被"确认"为越权。

现在必须走完两步：

1. **对象性**：同一身份（A）读原对象与相邻对象，响应差异显著且可复现。
   相同则说明参数不影响内容，直接不命中。
2. **越权性**：身份 B 读**同一个**相邻对象。
   - B 返回 200 且内容与 A 读到的**逐字节相同** → 服务端没有按归属做访问控制 → 命中；
   - B 被拒（403/401/拒绝措辞）→ 访问控制生效 → 不命中；
   - B 读到的内容不同 → 按身份渲染，属正常行为 → 不命中；
   - **目标没有配置身份 B** → 只能给 SUSPECTED（疑似）：证据指向越权，但缺
     "读到了别人的对象"这一步，不能写成"已复现"。
"""
from __future__ import annotations

from webvuln.contracts.attack import AttackFunction, register_attack
from webvuln.contracts.budget import BudgetExceeded
from webvuln.contracts.verdict import object_diff_verdict
from webvuln.detector.idor import (
    DENIED_MARKERS, fill_empty_object_params, object_alternative,
)
from webvuln.models.schemas import (
    AttackFunctionMeta, AttackResult, FindingCandidate, HttpSpec, RiskLevel,
    VulnType, now_iso,
)


@register_attack
class IDORReadProbe(AttackFunction):
    meta = AttackFunctionMeta(
        name="idor_read_probe",
        vuln_type=VulnType.IDOR,
        risk_level=RiskLevel.LOW,
        reversible=True,
        side_effects=(
            "5–7 次只读 GET（原对象/相邻对象各两次用于复验，配置了第二身份时"
            "再以身份 B 读取一次）"
        ),
        expected_signal=(
            "相邻对象响应与自身对象显著不同且可复现；身份 B 读到同一对象"
            "且内容逐字节一致（无第二身份时最高判疑似）"
        ),
        signal_tags=("idor", "越权", "对象引用"),
    )

    def execute(self, gateway, candidate: FindingCandidate, base: HttpSpec,
                decision_id: str) -> AttackResult:
        # 空参先补默认对象值（检测器同一口径）。v1.1.10：若检测阶段已观察到
        # 实际返回 200 的对象编号（object_ids），直接按该编号与相邻编号复验，
        # 不再假设对象从 1 开始；没有观察记录时才回落到 1 → 2。
        params = fill_empty_object_params(base.params)
        raw_value = base.params.get(candidate.parameter, "")
        if not (raw_value or "").strip():
            observed = [str(x).strip() for x in (candidate.object_ids or [])
                        if str(x).strip()]
            if len(observed) >= 2:
                current, neighbour = observed[0], observed[1]
            elif observed:
                current = observed[0]
                neighbour = object_alternative(current)
            else:
                current = params.get(candidate.parameter, "1")
                neighbour = object_alternative(current)
        else:
            current = params.get(candidate.parameter, raw_value)
            neighbour = object_alternative(current)
        params = {**params, candidate.parameter: current}
        if neighbour is None:
            return AttackResult(
                decision_id=decision_id, request=base, response_status=0,
                response_excerpt="[判定] 参数取值无法推断相邻对象，未发起请求",
                matched=False, suspected=False, executed_at=now_iso(),
            )

        spec_original = base.model_copy(update={
            "params": {**params, candidate.parameter: current}
        })
        spec_other = base.model_copy(update={
            "params": {**params, candidate.parameter: neighbour}
        })

        original = gateway.send_attack(spec_original)
        other = gateway.send_attack(spec_other)
        replay_original = gateway.send_attack(spec_original)
        replay_other = gateway.send_attack(spec_other)

        verdict = object_diff_verdict(
            original.body, other.body,
            replay_original.body, replay_other.body,
            id_a=current, id_b=neighbour,
            label_a="原对象", label_b="相邻对象",
        )

        denied = any(
            marker in (original.body + other.body).lower() for marker in DENIED_MARKERS
        )
        object_like = (verdict.matched
                       and original.status_code == 200
                       and other.status_code == 200
                       and not denied)

        matched = False
        suspected = False
        cross_note = ""
        if object_like:
            matched, suspected, cross_note = self._cross_identity(
                gateway, spec_other, other)

        notes = [verdict.reason]
        if denied:
            notes.append("响应含访问拒绝措辞，判为不可越权")
        if not matched and verdict.matched and not object_like:
            notes.append("状态码非 200，判为未命中")
        if cross_note:
            notes.append(cross_note)
        if suspected:
            notes.append("缺少第二身份，仅判疑似（SUSPECTED），不计入已确认")

        return AttackResult(
            decision_id=decision_id,
            request=spec_other,
            response_status=other.status_code,
            response_excerpt="[判定] " + "；".join(notes) + "\n" + other.body[:340],
            matched=matched,
            suspected=suspected and not matched,
            executed_at=now_iso(),
        )

    @staticmethod
    def _cross_identity(gateway, spec_other: HttpSpec, other) -> tuple[bool, bool, str]:
        """身份 B 读同一对象。返回 (确认, 疑似, 说明)。"""
        configured = getattr(gateway, "identity_configured", None)
        if not callable(configured):
            return False, True, "出口不提供身份查询，按未配置第二身份处理"
        if not configured(spec_other.url, "b"):
            return False, True, "目标未配置第二身份，双身份对照未执行"

        send_b = getattr(gateway, "send_attack_as_b", None)
        if not callable(send_b):
            return False, True, "出口不支持第二身份，双身份对照未执行"
        try:
            resp_b = send_b(spec_other)
            replay_b = send_b(spec_other)
        except Exception as exc:
            return False, True, f"身份 B 请求失败（{type(exc).__name__}），对照未完成"

        if resp_b.status_code in (401, 403):
            return False, False, f"身份 B 返回 {resp_b.status_code}，访问控制生效"
        if resp_b.status_code != 200:
            return False, False, f"身份 B 返回 {resp_b.status_code}，访问控制生效"
        body = getattr(resp_b, "body", "") or ""
        if any(marker in body.lower() for marker in DENIED_MARKERS):
            return False, False, "身份 B 的响应含拒绝措辞，访问控制生效"
        if body != getattr(replay_b, "body", None):
            return False, True, "身份 B 的响应不稳定，对照不可信"
        if body != other.body:
            return False, False, "身份 B 读到的内容与原身份不同，判为按身份渲染"
        return True, False, "身份 B 也读到了同一对象且内容逐字节一致，越权成立"


@register_attack
class IDORAccessProbe(AttackFunction):
    """越权访问验证（v1.1.5）：直接用第二身份访问候选对象并对照原身份。

    与 `idor_read_probe`（相邻对象差分）互补：本函数不换对象 id，只换身份
    ——原身份访问一次、第二身份重放两次确认稳定；两者 200 且响应逐字节一致
    判为越权成立。没有第二身份时只能给 SUSPECTED（对外映射为证据不足）。
    """

    meta = AttackFunctionMeta(
        name="idor_access_probe",
        vuln_type=VulnType.IDOR,
        risk_level=RiskLevel.LOW,
        reversible=True,
        side_effects="最多 3 次只读 GET（原身份一次、第二身份重放两次确认稳定）",
        expected_signal="第二身份访问同一对象返回 200 且与原身份响应逐字节一致",
        signal_tags=("越权访问", "access_control", "identity_b"),
    )

    def execute(self, gateway, candidate: FindingCandidate, base: HttpSpec,
                decision_id: str) -> AttackResult:
        # 空参补默认对象值：两个身份都访问同一个具体对象，而不是空串。
        # v1.1.10：优先用检测阶段观察到的 200 对象编号；v1.1.14：优先复验
        # 检测阶段触发差异的对照对象（如 1002 他人资源），避免只测原对象
        # （1001 自有）而漏掉越权目标；旧候选无该字段时行为不变。
        params = fill_empty_object_params(base.params)
        raw_value = base.params.get(candidate.parameter, "")
        if not (raw_value or "").strip():
            observed = [str(x).strip() for x in (candidate.object_ids or [])
                        if str(x).strip()]
            suspect = str(getattr(candidate, "suspect_object_id", "") or "").strip()
            if suspect:
                params = {**params, candidate.parameter: suspect}
            elif observed:
                params = {**params, candidate.parameter: observed[0]}
        spec = base.model_copy(update={"params": params})
        resp_a = gateway.send_attack(spec)
        configured = getattr(gateway, "identity_configured", None)
        send_b = getattr(gateway, "send_attack_as_b", None)
        if not callable(configured) or not configured(spec.url, "b") \
                or not callable(send_b):
            return AttackResult(
                decision_id=decision_id, request=spec,
                response_status=resp_a.status_code,
                response_excerpt=(
                    "[判定] 目标未配置第二身份，越权访问无法确认，仅判疑似（SUSPECTED）\n"
                    + resp_a.body[:320]
                ),
                matched=False, suspected=True, executed_at=now_iso(),
            )
        try:
            resp_b1 = send_b(spec)
            resp_b2 = send_b(spec)
        except BudgetExceeded:
            raise
        except Exception as exc:  # noqa: BLE001 — 对照请求失败只降为疑似并留痕
            return AttackResult(
                decision_id=decision_id, request=spec,
                response_status=resp_a.status_code,
                response_excerpt=(
                    f"[判定] 第二身份请求失败（{type(exc).__name__}），"
                    "对照未完成，仅判疑似\n" + resp_a.body[:300]
                ),
                matched=False, suspected=True, executed_at=now_iso(),
            )
        denied = any(marker in (resp_b1.body or "").lower()
                     for marker in DENIED_MARKERS)
        if resp_b1.status_code in (401, 403) or denied:
            note = f"第二身份返回 {resp_b1.status_code} 或拒绝措辞，访问控制生效"
            matched = suspected = False
        elif resp_b1.body != resp_b2.body:
            note = "第二身份响应不稳定，对照不可信，仅判疑似"
            matched, suspected = False, True
        elif resp_b1.status_code == 200 and resp_b1.body == resp_a.body:
            note = "第二身份读到的内容与原身份逐字节一致，越权访问成立"
            matched, suspected = True, False
        else:
            note = "第二身份读到的内容与原身份不同，判为按身份渲染"
            matched = suspected = False
        return AttackResult(
            decision_id=decision_id, request=spec,
            response_status=resp_b1.status_code,
            response_excerpt=(f"[判定] {note}\n" + (resp_b1.body or "")[:320]),
            matched=matched, suspected=suspected and not matched,
            executed_at=now_iso(),
        )
