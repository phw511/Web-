"""IDOR 检测器：相邻对象引用的响应差异 + 双身份对照（v1.1.1）。

## 为什么必须有两个身份（D3）

v1.1.0 的判据是"换一个对象 id 后响应内容不同且可复现"。可是扫描全程只有
一个匿名身份，判据里没有"用户 A 的凭证能否读到用户 B 的对象"这一步——
任何带 id 参数的公开目录（商品页、文档页、员工列表）都会被报越权，而且
确认攻击复用同一个差异判定函数，于是"疑似"被直接写成"已确认"。

现在的判定分两层：

1. **对象性**：`id=1` 与 `id=2` 的响应必须显著不同且可复现。相同就说明
   这个参数根本不影响内容（不是对象引用），直接放弃。
2. **越权性**：身份 B 去读"身份 A 读到的那个对象"，若 B 拿到**完全相同**
   的内容且状态 200、无拒绝措辞，说明服务端没有按归属做访问控制。
   - 有 B 身份：这一层可判定，攻击函数可给出 CONFIRMED；
   - 无 B 身份：只有第一层，检测器产出候选但 claim 明确写"仅构成疑似"，
     攻击函数也只能给 SUSPECTED（不可签署、不计入 TP）。

页面自身不稳定时直接放弃：IDOR 的证据是"换个对象拿到不同内容"，如果原对象
自己每次返回都不一样，这个差异就没有任何信息量。
"""
from __future__ import annotations

from webvuln.contracts.detector import BaseDetector
from webvuln.contracts.verdict import differential_verdict
from webvuln.detector.failures import PROBE_FAILURES
from webvuln.models.schemas import (
    FindingCandidate, HttpSpec, VulnType, now_iso, uid,
)

# 参数名提示词：出现这些词说明它可能是对象引用，值得换值试一次。
HINTS = ("id", "user", "uid", "account", "order", "doc", "file", "record")

# 拦截页常见措辞：命中说明"访问被拒绝"，而不是"对象可越权读取"
DENIED_MARKERS = ("access denied", "forbidden", "unauthorized", "not allowed",
                  "权限不足", "无权访问")


def object_alternative(value: str) -> str | None:
    """给出一个"相邻对象"的取值；无法推断时返回 None（不探测）。

    空参数（清单导入的样本参数值都是空串）按默认对象值 "1" 处理，相邻值为 "2"。
    """
    if not (value or "").strip():
        return "1"
    if value.isdigit():
        return str(int(value) + 1)
    if any(hint in value.lower() for hint in HINTS):
        return "1" if value != "1" else "2"
    return None


def fill_empty_object_params(params: dict[str, str], default: str = "1") -> dict[str, str]:
    """把空值参数补成默认对象值，非空参数原样保留。

    检测器与两个 IDOR 攻击函数共用这一份归一化：空参的"原对象"是 default，
    相邻对象是 default 的下一个取值（见 `object_alternative`）。
    """
    return {k: (v if (v or "").strip() else default) for k, v in params.items()}


def _with_headers(spec: HttpSpec, headers: dict) -> HttpSpec:
    if not headers:
        return spec
    return spec.model_copy(update={"headers": {**spec.headers, **headers}})


def _denied(resp) -> bool:
    body = (getattr(resp, "body", "") or "").lower()
    return any(marker in body for marker in DENIED_MARKERS)


class IDORDetector(BaseDetector):
    name = "idor_object_reference_v2"
    vuln_types = (VulnType.IDOR,)

    alt = staticmethod(object_alternative)

    def detect(self, gateway, target, base, scan_id) -> list[FindingCandidate]:
        out: list[FindingCandidate] = []
        headers_a = dict(getattr(target, "auth_headers_a", {}) or {})
        headers_b = dict(getattr(target, "auth_headers_b", {}) or {})
        dual = bool(headers_a) and bool(headers_b)
        base_a = _with_headers(base, headers_a)
        raw_params = dict(base_a.params)
        empty_params = [k for k, v in raw_params.items()
                        if not (v or "").strip()]

        # 空参先用默认对象值 "1" 重建基线（清单导入的样本参数值全是空串）。
        base_filled = base_a.model_copy(update={
            "params": fill_empty_object_params(raw_params)})
        try:
            baseline = gateway.send(base_filled)
            baseline_replay = gateway.send(base_filled)
        except PROBE_FAILURES:
            return out

        if baseline.status_code == 200:
            for param, value in base_filled.params.items():
                alt = object_alternative(value)
                if not alt:
                    continue
                spec = base_filled.model_copy(update={
                    "params": {**base_filled.params, param: alt}})
                try:
                    other = gateway.send(spec)
                    other_replay = gateway.send(spec)
                except PROBE_FAILURES:
                    continue
                if other.status_code != 200:
                    continue
                verdict = differential_verdict(
                    baseline.body, other.body,
                    baseline_replay.body, other_replay.body,
                    label_a="原对象", label_b=f"相邻对象({param}={alt})",
                )
                if not verdict.matched or _denied(other):
                    continue
                out.append(self._build_candidate(
                    gateway, target, scan_id, base, headers_b, dual,
                    param, alt, spec, other, verdict))
            return out

        # 基线非 200：普通参数维持原口径直接放弃；只有空参数允许降级——
        # 拿不到"原对象"基线时，分别取 1 与 2 两个候选对象互比对象性证据。
        # 仍要求各自重放稳定，且至少一方 200：两边都非 200 时响应差异只是
        # 错误页/404 模板的差别，不作为对象证据。
        if not empty_params:
            return out
        for param in empty_params:
            pair: dict[str, tuple] = {}
            specs: dict[str, HttpSpec] = {}
            for value in ("1", "2"):
                spec = base_a.model_copy(update={
                    "params": {**raw_params, param: value}})
                specs[value] = spec
                try:
                    resp = gateway.send(spec)
                    replay = gateway.send(spec)
                except PROBE_FAILURES:
                    pair = {}
                    break
                pair[value] = (resp, replay)
            if not pair:
                continue
            first, first_replay = pair["1"]
            second, second_replay = pair["2"]
            verdict = differential_verdict(
                first.body, second.body, first_replay.body, second_replay.body,
                label_a=f"对象({param}=1)", label_b=f"对象({param}=2)",
            )
            if not verdict.matched or _denied(first) or _denied(second):
                continue
            if second.status_code == 200:
                alt, spec, other = "2", specs["2"], second
            elif first.status_code == 200:
                alt, spec, other = "1", specs["1"], first
            else:
                continue
            out.append(self._build_candidate(
                gateway, target, scan_id, base, headers_b, dual,
                param, alt, spec, other, verdict))
        return out

    def _build_candidate(self, gateway, target, scan_id, base, headers_b,
                         dual, param, alt, spec, other, verdict
                         ) -> FindingCandidate:
        _, b_note = self._cross_identity(
            gateway, spec, other, headers_b, alt, param)
        if dual:
            claim = (f"参数「{param}」对象引用差异成立：{verdict.reason}；"
                     f"{b_note}")
        else:
            claim = (f"参数「{param}」疑似对象引用：{verdict.reason}；"
                     "目标未注册第二个身份，无法证明\"读到了别人的对象\"，"
                     "仅构成疑似（确认需两身份对照）")
        return FindingCandidate(
            id=uid("cand"), scan_id=scan_id, target_id=target.id,
            vuln_type=VulnType.IDOR, endpoint=base.url, parameter=param,
            endpoint_params=dict(base.params),
            claim=claim, detector=self.name, created_at=now_iso(),
            response_excerpt=_excerpt(other.body),
            response_status=other.status_code,
        )

    @staticmethod
    def _cross_identity(gateway, spec: HttpSpec, other, headers_b: dict,
                        alt: str, param: str) -> tuple[bool, str]:
        """身份 B 读取同一对象，判断越权是否成立。返回 (是否成立, 说明)。"""
        if not headers_b:
            return False, "未配置身份 B，跳过双身份对照"
        try:
            resp_b = gateway.send(_with_headers(spec, headers_b))
            replay_b = gateway.send(_with_headers(spec, headers_b))
        except PROBE_FAILURES:
            return False, "身份 B 请求失败，双身份对照未完成"
        if resp_b.status_code != 200:
            return False, f"身份 B 读取同一对象返回 {resp_b.status_code}，访问控制生效"
        if resp_b.body != replay_b.body:
            return False, "身份 B 的响应不稳定，双身份对照不可信"
        if _denied(resp_b):
            return False, "身份 B 的响应含拒绝措辞，判为访问控制生效"
        if resp_b.body != other.body:
            # 同一 URL 对不同身份返回不同内容，通常是"按身份个性化"的正常行为，
            # 不能据此断言越权（宁可漏报）。
            return False, "身份 B 读到的内容与原身份不同，判为按身份渲染"
        return True, f"身份 B 也读到了同一对象（{param}={alt}）且内容逐字节一致"


def _excerpt(body: str) -> str:
    return (body or "")[:400].replace("\n", " ")
