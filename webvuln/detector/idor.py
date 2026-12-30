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

## v1.1.10：不假设对象编号从 1 开始

空参（清单导入的样本参数值全是空串）先按默认对象值 1 → 相邻 2 试，但 1、2
不是唯一可能的编号来源：
- 1 为 200 而 2 非 200 时，继续探 3..5 与清单说明/请求模板里的编号线索；
- 1、2 均非 200 时，不再直接放弃，改探 3..5 与清单线索，取实际返回 200 的
  编号做相邻对象互比；
- 检测阶段观察到的 200 编号写入候选 `object_ids`，审批后的两个 IDOR 探针
  按该编号复验，不再从 1 猜起。

## v1.1.14：清单声明的资源归属编号 + 内容差分

正式集公开清单的 `target.accounts[].owns_resources` 明确列出角色拥有的
对象编号（如 `user_std: ['1001']`、`user_mgr: ['1002']`），但样本描述里
没有编号线索；检测器原先只探 1..5 与描述线索，导致"他人资源 1002"从未
被请求。现在把 `target.owns_resources` 与端点 `id_hints` 合并作为发现线索，
优先探测清单声明的真实对象编号。

同时改用 `object_diff_verdict`：同一 JSON 模板换 id/data 时两个对象响应
长度接近（达不到 20% 长度差阈值），归一化对象编号后正文仍不同即可确认
对象性；双身份对照口径不变，仍须证明"身份 B 读到了同一对象"。
"""
from __future__ import annotations

from webvuln.contracts.detector import BaseDetector
from webvuln.contracts.verdict import object_diff_verdict
from webvuln.detector.failures import PROBE_FAILURES
from webvuln.models.schemas import (
    FindingCandidate, HttpSpec, VulnType, now_iso, uid,
)

# 参数名提示词：出现这些词说明它可能是对象引用，值得换值试一次。
HINTS = ("id", "user", "uid", "account", "order", "doc", "file", "record")

# 拦截页常见措辞：命中说明"访问被拒绝"，而不是"对象可越权读取"
DENIED_MARKERS = ("access denied", "forbidden", "unauthorized", "not allowed",
                  "权限不足", "无权访问")

# v1.1.10：默认对象 1、2 不可用时的探测编号范围（清单说明里的编号线索
# 由调用方另行传入，最多取 MAX_HINT_IDS 个）。
DISCOVERY_RANGE = ("1", "2", "3", "4", "5")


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


def _probe_pair(gateway, spec: HttpSpec):
    """同一请求发两次确认响应稳定；出口失败返回 None。"""
    try:
        resp = gateway.send(spec)
        replay = gateway.send(spec)
    except PROBE_FAILURES:
        return None
    return resp, replay


def _ordered_ids(*groups, exclude: tuple[str, ...] = ()) -> list[str]:
    out: list[str] = []
    for group in groups:
        for item in group:
            value = str(item or "").strip()
            if value and value not in exclude and value not in out:
                out.append(value)
    return out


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
        # v1.1.14：清单声明的资源归属编号（如 1001/1002）是真实对象编号线索，
        # 与端点说明/请求模板里的编号线索合并，排在通用 3..5 之前优先探测。
        hint_ids = _ordered_ids(
            getattr(target, "owns_resources", ()) or (),
            getattr(base, "id_hints", ()) or (),
        )

        # 空参先用默认对象值 "1" 重建基线（清单导入的样本参数值全是空串）。
        base_filled = base_a.model_copy(update={
            "params": fill_empty_object_params(raw_params)})
        baseline_pair = _probe_pair(gateway, base_filled)
        if baseline_pair is None:
            return out
        baseline, baseline_replay = baseline_pair

        if baseline.status_code == 200:
            for param, value in base_filled.params.items():
                alt = object_alternative(value)
                if not alt:
                    continue
                spec = base_filled.model_copy(update={
                    "params": {**base_filled.params, param: alt}})
                other_pair = _probe_pair(gateway, spec)
                if other_pair is None:
                    continue
                other, other_replay = other_pair
                if other.status_code == 200:
                    verdict = object_diff_verdict(
                        baseline.body, other.body,
                        baseline_replay.body, other_replay.body,
                        id_a=value, id_b=alt,
                        label_a="原对象", label_b=f"相邻对象({param}={alt})",
                    )
                    if verdict.matched and not _denied(other):
                        out.append(self._build_candidate(
                            gateway, target, scan_id, base, headers_b, dual,
                            param, alt, spec, other, verdict,
                            object_ids=[value, alt]))
                    # 200 但无差异：参数不影响内容（非对象引用），不再扩大探测
                    continue
                # v1.1.10：原对象 1 存在但相邻对象 2 非 200——不假设编号连续，
                # 继续在 3..5 与清单编号线索里找第二个 200 对象与 1 互比。
                if param in empty_params:
                    cand = self._discover_candidate(
                        gateway, target, scan_id, base, base_filled, param,
                        headers_b, dual, hint_ids=hint_ids,
                        anchor_id=value, anchor_pair=baseline_pair)
                    if cand is not None:
                        out.append(cand)
            return out

        # 基线非 200：普通参数维持原口径直接放弃；只有空参数允许降级。
        # 先用 1 与 2 两个候选对象互比对象性证据（至少一方 200 才可能成立）；
        # 1、2 均非 200 时继续按 3..5 与清单编号线索寻找实际返回 200 的对象。
        if not empty_params:
            return out
        for param in empty_params:
            spec_two = base_filled.model_copy(update={
                "params": {**base_filled.params, param: "2"}})
            pair_two = _probe_pair(gateway, spec_two)
            if pair_two is None:
                continue
            first, first_replay = baseline_pair
            second, second_replay = pair_two
            verdict = object_diff_verdict(
                first.body, second.body, first_replay.body, second_replay.body,
                id_a="1", id_b="2",
                label_a=f"对象({param}=1)", label_b=f"对象({param}=2)",
            )
            if verdict.matched and not _denied(first) and not _denied(second):
                if second.status_code == 200:
                    out.append(self._build_candidate(
                        gateway, target, scan_id, base, headers_b, dual,
                        param, "2", spec_two, second, verdict,
                        object_ids=["1", "2"]))
                    continue
                if first.status_code == 200:
                    spec_one = base_filled.model_copy(update={
                        "params": {**base_filled.params, param: "1"}})
                    out.append(self._build_candidate(
                        gateway, target, scan_id, base, headers_b, dual,
                        param, "1", spec_one, first, verdict,
                        object_ids=["2", "1"]))
                    continue

            if first.status_code != 200 and second.status_code != 200:
                cand = self._discover_candidate(
                    gateway, target, scan_id, base, base_filled, param,
                    headers_b, dual, hint_ids=hint_ids,
                    preknown={"1": baseline_pair, "2": pair_two})
                if cand is not None:
                    out.append(cand)
        return out

    def _discover_candidate(
        self, gateway, target, scan_id, base, base_spec: HttpSpec, param: str,
        headers_b: dict, dual: bool, *, hint_ids: list[str],
        anchor_id: str | None = None, anchor_pair=None,
        preknown: dict | None = None,
    ) -> FindingCandidate | None:
        """按 3..5 与清单编号线索寻找两个返回 200 的对象并做差分。

        - `anchor_pair` 非空：原对象（如 id=1）已知 200，找第二个 200 对象与它比；
        - `preknown` 非空：1、2 的响应已知（均非 200），在后续编号里找两个 200。
        """
        known: dict[str, tuple] = dict(preknown or {})
        specs: dict[str, HttpSpec] = {}

        def spec_for(oid: str) -> HttpSpec:
            if oid not in specs:
                specs[oid] = base_spec.model_copy(update={
                    "params": {**base_spec.params, param: oid}})
            return specs[oid]

        def fetch(oid: str):
            if oid in known:
                return known[oid]
            pair = _probe_pair(gateway, spec_for(oid))
            if pair is not None:
                known[oid] = pair
            return pair

        ids = _ordered_ids(hint_ids, DISCOVERY_RANGE[2:], exclude=("1", "2"))

        if anchor_pair is not None and anchor_id:
            anchor_resp, anchor_replay = anchor_pair
            for oid in ids:
                pair = fetch(oid)
                if pair is None:
                    continue
                resp, replay = pair
                if resp.status_code != 200 or _denied(resp):
                    continue
                verdict = object_diff_verdict(
                    anchor_resp.body, resp.body, anchor_replay.body, replay.body,
                    id_a=anchor_id, id_b=oid,
                    label_a=f"对象({param}={anchor_id})",
                    label_b=f"对象({param}={oid})",
                )
                if verdict.matched:
                    return self._build_candidate(
                        gateway, target, scan_id, base, headers_b, dual,
                        param, oid, spec_for(oid), resp, verdict,
                        object_ids=[anchor_id, oid])
            return None

        found: list[tuple[str, object, object]] = []
        for oid in ids:
            pair = fetch(oid)
            if pair is None:
                continue
            resp, replay = pair
            if resp.status_code == 200 and not _denied(resp):
                found.append((oid, resp, replay))
                if len(found) >= 2:
                    break

        # 只找到一个 200 对象时，再试它的相邻编号是否也是 200（编号可能不连续）
        if len(found) == 1 and found[0][0].isdigit():
            first_id = found[0][0]
            for partner in (str(int(first_id) + 1), str(int(first_id) - 1)):
                if partner in ("1", "2") or partner == first_id:
                    continue
                if partner in known:
                    pair = known[partner]
                else:
                    pair = fetch(partner)
                if pair is None:
                    continue
                resp, replay = pair
                if resp.status_code == 200 and not _denied(resp):
                    found.append((partner, resp, replay))
                    break

        if len(found) < 2:
            return None

        first_id, first, first_replay = found[0]
        second_id, second, second_replay = found[1]
        verdict = object_diff_verdict(
            first.body, second.body, first_replay.body, second_replay.body,
            id_a=first_id, id_b=second_id,
            label_a=f"对象({param}={first_id})",
            label_b=f"对象({param}={second_id})",
        )
        if not verdict.matched or _denied(first) or _denied(second):
            return None
        return self._build_candidate(
            gateway, target, scan_id, base, headers_b, dual,
            param, second_id, spec_for(second_id), second, verdict,
            object_ids=[first_id, second_id])

    def _build_candidate(self, gateway, target, scan_id, base, headers_b,
                         dual, param, alt, spec, other, verdict,
                         object_ids: list[str] | None = None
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
            object_ids=list(object_ids or []),
            # 仅当对照对象来自清单声明的资源归属线索时，显式指定给双身份探针
            # 复验"他人资源"；通用相邻对象发现维持既有 object_ids[0] 口径。
            suspect_object_id=(str(alt) if str(alt) in {
                str(x).strip() for x in (getattr(target, "owns_resources", ()) or ())
            } else ""),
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
