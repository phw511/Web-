"""探测载荷与差异判定的唯一口径。

为什么放在契约层而不是某个实现包里：检测器（`detector/`）与攻击函数
（`attacker/attacks/`）分属两个包，但都要回答同一个问题——"两个响应的差异
到什么程度才算命中"。v1.0.1 之前两边各写一份阈值（20% / 15%），且都不做复验，
结果是同一个页面上检测器说"不是注入"、攻击函数说"已复现"，最终结论取决于
谁后说话。这类分叉不会自己报错，只会让结论不可信。

口径必须是单点定义。要改，改这里。

## 载荷为什么带尾部闭合引号与注释符

`' AND '1'='1` 这种载荷只有在"注入点后面没有残留模板"时才成立。真实的拼接
形态通常是 `name LIKE '%{input}%'`，载荷拼进去会变成：

    name LIKE '%' AND '1'='1%'

尾部那个 `%'` 会把条件变成 `'1' = '1%'`，恒假。于是恒真与恒假两个探测都返回
0 行，差异为 0 —— 布尔检测形同废纸。加上 `' -- ` 把残留部分注释掉，载荷在
任何 `'{input}'` / `'%{input}%'` 形态下都能构成合法 SQL：

    name LIKE '%' AND '1'='1' -- %'   →  全部行
    name LIKE '%' AND '1'='2' -- %'   →  0 行

副作用是语义等价的载荷（`' AND 1=1 -- `）也能命中——这正是我们要的：
判据来自 SQL 语义，而不是"检测器发了什么字符串"。
"""
from __future__ import annotations

import html
import re
from dataclasses import dataclass
from typing import Sequence

# ---- SQL 注入探测载荷（检测器与攻击函数共用，不许各写一份） ----
# v1.1.10：引号形态改为 OR 语境（`' OR '1'='1' -- `），覆盖原 AND 形态在
# 部分拼接模板里不产生差分的场景；另补"前导单引号 + 数值"形态，与纯数值
# `0 OR ...` 一起覆盖字符串/数值两类上下文。
SQLI_ERROR_PAYLOAD = "'"
SQLI_TRUE_PAYLOAD = "' OR '1'='1' -- "
SQLI_FALSE_PAYLOAD = "' OR '1'='2' -- "
SQLI_QUOTED_NUM_TRUE_PAYLOAD = "' OR 1=1 -- "
SQLI_QUOTED_NUM_FALSE_PAYLOAD = "' OR 1=2 -- "

# 数值上下文（WHERE id = {input}）拼入带引号载荷直接语法错误；字符串上下文
# 拼入无引号形态也可能报错。数值形态自带左操作数 `0 OR ...`：拼在空值后是
# `id = 0 OR 1=1`，拼在数字后是 `id = 10 OR 1=1`，两种都构成合法 SQL；
# 拼进字符串字面量则只是普通文本，不产生差分。
SQLI_NUM_TRUE_PAYLOAD = "0 OR 1=1 -- "
SQLI_NUM_FALSE_PAYLOAD = "0 OR 1=2 -- "


def sqli_boolean_pairs(value: str) -> tuple[tuple[str, str], ...]:
    """布尔探测载荷对（恒真, 恒假），与取值类型匹配的形态排在前面。

    - 纯数字取值：先纯数值形态，再两种引号形态；
    - 空值（清单导入的空参）：引号形态优先，纯数值形态兜底数值上下文；
    - 非空且非数字：只试两种引号形态——纯数值 `0 OR ...` 拼在普通字符串后
      既破坏字符串字面量也构不成合法数值表达式，试了只是白耗预算。
    检测器与攻击函数共用这一份排序。
    """
    numeric = (SQLI_NUM_TRUE_PAYLOAD, SQLI_NUM_FALSE_PAYLOAD)
    quoted = (SQLI_TRUE_PAYLOAD, SQLI_FALSE_PAYLOAD)
    quoted_num = (SQLI_QUOTED_NUM_TRUE_PAYLOAD, SQLI_QUOTED_NUM_FALSE_PAYLOAD)
    text = str(value or "").strip()
    if text.isdigit():
        return (numeric, quoted, quoted_num)
    if not text:
        return (quoted, quoted_num, numeric)
    return (quoted, quoted_num)


def sql_control_payload(payload: str) -> str:
    """与探测载荷等长的惰性对照（v1.1.10 起检测器与探针共用）。

    回显型站点会把载荷原样打印出来，响应长度天然变长；把它当成
    "联合查询注入了结果集"就是 D5 的误报。等长对照与载荷只差内容、
    不差长度，两者响应的差异才可能来自 SQL 语义。
    """
    prefix = "wvctl"
    return prefix + "z" * max(len(payload) - len(prefix), 1)

# 只收"报错才会出现"的短语。产品名（mysql / sqlite / postgresql）不算证据——
# 正常文档、页脚、教程里到处都有，把它们当特征就是在制造误报。
ERROR_KEYWORDS = (
    "sql syntax", "you have an error in your sql", "syntax error",
    "unterminated quoted string", "quoted string not properly",
    "ora-0", "odbc sql server", "postgresql error", "mysql_fetch", "mysqli_",
    "sqlite3.operationalerror", "sqlstate[", "unrecognized token",
    "no such column", "no such table",
)

# 响应长度差异阈值。只在"复验通过"的前提下才有意义。
DIFF_THRESHOLD = 0.2

# ---- 敏感路径特征：必须是"只在该文件里才会出现"的短语 ----
# 反面教材（v1.0.1 的 bug）：把 "=" 当特征。任何 HTML 页面都有 class="x"，
# 于是每个返回 200 的页面都被判成"配置暴露已复现"。
CONFIG_SIGNATURES: dict[str, tuple[str, ...]] = {
    ".git/head": ("ref: refs/",),
    ".git/config": ("[core]", "repositoryformatversion"),
    ".env": ("db_password=", "app_key=", "secret_key=", "aws_secret_access_key="),
    ".ds_store": ("bud1",),
    "server-status": ("apache server status",),
    ".svn/entries": ("<?xml", "svn://"),
    "web.config": ("<configuration>",),
    "phpinfo": ("php version",),
}

# 路径不在上表时用的通用特征：目录列表与源码泄露的形态。
CONFIG_DEFAULT_SIGNATURES = (
    "index of /",
    "[to parent directory]",
    "<?php",
)


@dataclass(frozen=True)
class DiffVerdict:
    """判定结果。`reason` 会被写进候选/结论的 claim，必须能被人复核。"""

    matched: bool
    reason: str
    ratio: float = 0.0


def length_ratio(body_a: str, body_b: str) -> float:
    """两个响应的长度差比例（0~1）。用于"值不值得复验"的前置筛选。"""
    bigger = max(len(body_a), len(body_b), 1)
    return abs(len(body_a) - len(body_b)) / bigger


def differential_verdict(
    body_a: str,
    body_b: str,
    replay_a: str,
    replay_b: str,
    *,
    threshold: float = DIFF_THRESHOLD,
    label_a: str = "探测A",
    label_b: str = "探测B",
) -> DiffVerdict:
    """判定"两次不同请求的响应差异"是否可作证据。

    复验是硬要求：同一请求重放必须拿到**逐字节相同**的响应。页面自带随机内容
    （时间戳、CSRF token、A/B 分流）时，任何基于长度或内容的差异都不可信——
    那个差异是噪声，不是注入证据。此时返回不命中，即宁可漏报。

    为什么不用"差异 > N 倍抖动"的阈值法：抖动本身是随机的，倍数关系在样本少
    时不稳定，实测 30 次扫描仍有 5 次误报。要求"重放逐字节相同"把"页面自己在
    变"变成确定性排除，代价是这类页面一律不判命中。
    """
    if replay_a != body_a or replay_b != body_b:
        unstable = []
        if replay_a != body_a:
            unstable.append(label_a)
        if replay_b != body_b:
            unstable.append(label_b)
        return DiffVerdict(
            False,
            f"响应不稳定：{'/'.join(unstable)} 重放结果不一致，"
            "该页面含动态内容，长度差不可作为证据",
        )

    if not body_a and not body_b:
        return DiffVerdict(False, "两侧响应均为空，无可比内容")

    ratio = length_ratio(body_a, body_b)
    if ratio > threshold:
        return DiffVerdict(
            True,
            f"{label_a}/{label_b} 响应长度 {len(body_a)}/{len(body_b)} 字节，"
            f"差异 {ratio:.0%} 超过阈值 {threshold:.0%}，且重放逐字节一致",
            ratio,
        )
    return DiffVerdict(
        False,
        f"{label_a}/{label_b} 响应长度差异仅 {ratio:.0%}，未达阈值 {threshold:.0%}",
        ratio,
    )


def object_diff_verdict(
    body_a: str,
    body_b: str,
    replay_a: str,
    replay_b: str,
    *,
    id_a: str = "",
    id_b: str = "",
    label_a: str = "原对象",
    label_b: str = "相邻对象",
) -> DiffVerdict:
    """对象引用差分（IDOR 专用，检测器与攻击函数共用）。

    在 `differential_verdict` 的稳定性与长度差判据之上补一条内容判据：
    两个不同对象的响应往往体量接近（如同一 JSON 模板只换了 `id` 与 `data`），
    长度差达不到 20% 阈值，但把两侧响应里的对象编号归一化为 `<ID>` 之后
    正文仍不同——这才是"参数真的指向不同对象"的证据。

    只替换明确给出的 `id_a` / `id_b`（长的先替换），因此"原样回显 id"的
    页面归一化后正文一致，不会被误判成越权；稳定性要求与原判据一致，
    响应不稳定的页面一律不命中（宁可漏报）。
    """
    base = differential_verdict(body_a, body_b, replay_a, replay_b,
                                label_a=label_a, label_b=label_b)
    if base.matched or "响应不稳定" in base.reason or (not body_a and not body_b):
        return base
    ids = sorted({str(x).strip() for x in (id_a, id_b) if str(x).strip()},
                 key=len, reverse=True)
    if not ids:
        return base

    def normalize(text: str) -> str:
        out = text or ""
        for oid in ids:
            out = out.replace(oid, "<ID>")
        return out

    norm_a, norm_b = normalize(body_a), normalize(body_b)
    if norm_a != norm_b:
        return DiffVerdict(
            True,
            f"{label_a}/{label_b} 响应长度 {len(body_a)}/{len(body_b)} 字节，"
            f"差异 {base.ratio:.0%} 未达长度阈值，但归一化对象编号后正文仍不同，"
            "且重放逐字节一致",
            base.ratio,
        )
    return base


def _normalized(text: str) -> str:
    """HTML 反转义 + 空白折叠。

    为什么必须反转义：站点对输入做 HTML 转义后，原始载荷不再逐字出现，
    `payload in body` 会失效；但**特征词**（`file:///etc/passwd`、`admin`、
    `7*7`）仍留在转义后的回显里，于是"转义回显"被误判成"服务端解析了载荷"。
    把两侧都落到同一比较域后，转义形态与原文形态等价，回显才判得准。

    多轮反转义是为了覆盖 `&amp;lt;` 这类双重转义；空白折叠覆盖服务端在
    回显中插入换行/缩进的形态。
    """
    out = text or ""
    for _ in range(3):
        nxt = html.unescape(out)
        if nxt == out:
            break
        out = nxt
    return re.sub(r"\s+", " ", out).strip()


def residual_text(body: str, echoed: Sequence[str] = ()) -> str:
    """把响应中"仅回显的载荷"剔除后的剩余文本。

    特征词判定必须在这个剩余文本上做：`7*7`、`file:///etc/passwd` 这类词
    本身就包含在载荷里，不剔除就等于"拿载荷证明载荷"。
    """
    text = _normalized(body)
    for payload in echoed:
        normalized = _normalized(payload)
        if normalized:
            text = text.replace(normalized, "")
    return text


def content_verdict(
    body: str,
    markers: Sequence[str],
    *,
    label: str = "响应",
    echoed: Sequence[str] = (),
) -> DiffVerdict:
    """判定响应体是否包含指定特征短语（大小写不敏感）。

    `echoed` 传入本次探测的载荷：其原文/转义形态会先从响应中剔除，
    避免"载荷自带的特征词"被算成服务端证据。
    """
    lowered = residual_text(body, echoed).lower()
    for marker in markers:
        if marker.lower() in lowered:
            return DiffVerdict(True, f"{label}命中特征「{marker}」")
    return DiffVerdict(False, f"{label}未命中任何已知特征")


def error_keyword_verdict(body: str) -> DiffVerdict:
    """数据库报错特征判定：只有报错语句本身算证据。"""
    return content_verdict(body, ERROR_KEYWORDS, label="错误型响应")


def evaluated_verdict(
    body: str,
    payload: str,
    markers: Sequence[str],
    *,
    require_context: str | None = None,
    label: str = "响应",
) -> DiffVerdict:
    """判定"服务端是否真的解析了载荷"（模板/反序列化/服务端副作用类共用）。

    三步，缺一不可：
    1. **剔除回显**：载荷原文及其 HTML 转义形态先移出比较域。回显型站点
       会把载荷原样打印（还常做转义），不剔除就是拿载荷证明载荷；
    2. **特征命中**：剩余文本里出现"只有真求值才会产生"的短语（如 `wvxss7k49`）；
    3. **上下文仍在**：服务端自己输出的部分里仍能见到标记前缀，说明那是求值
       结果而不是页面别处的巧合。

    第 3 步是可选的，只对"标记 + 求值结果"型载荷（SSTI/DESER）有意义。
    """
    residue = residual_text(body, (payload,))
    if require_context and require_context not in residue:
        return DiffVerdict(False, "回显已剔除，剩余文本中未见求值上下文（判定为仅回显）")
    return content_verdict(body, markers, label=label, echoed=(payload,))


# ---- LFI 命中特征：系统/配置文件行 + 通用标记类返回 ----
# 只收"读到该文件才会出现"的短语，以及标记类返回（flag{...} 等）的保守正则。
LFI_GENERIC_INDICATORS: tuple[str, ...] = (
    "root:x:0:0:",            # /etc/passwd
    "[extensions]",           # php.ini
    "boot loader",            # boot.ini
    "for 16-bit app support", # win.ini
    "volume serial number",   # Windows 目录列表
)
# 标记类返回：flag{...} / ctf{...} 等，长度设下限避免把普通文本里的
# 同名短串当成证据；要求前一个字符不是字母数字，避免误配 `megaflag{...}`。
LFI_FLAG_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_])(?:flag|ctf|htb|thm|picoctf)\{[^{}\s]{4,128}\}",
    re.IGNORECASE,
)
# v1.1.10：受限正文形态（如 `key=[value]`）。这类键值对在正常页面的脚本里
# 也可能出现（`arr=[...]`），所以只作为"提示但需基线复核"的候选特征：
# 命中后必须确认同一串不在未注入基线响应里，否则不算证据。
LFI_RESTRICTED_PAIR_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_])[A-Za-z_][A-Za-z0-9_]{0,31}=\[[^\[\]\r\n<>]{1,200}\]"
)


@dataclass(frozen=True)
class LfiVerdict:
    """LFI 响应判定结果。

    `needs_baseline` 只在命中"通用标记类返回"时为真：这个标记可能是正常页面
    自带的文字，必须再拿一次未注入的基线响应比对（标记在基线里也有就不算证据）。
    系统文件行与清单声明的标记不需要这一步。
    """

    matched: bool
    reason: str
    marker: str = ""
    kind: str = ""            # declared / indicator / generic / ""
    needs_baseline: bool = False


def lfi_content_verdict(
    body: str,
    payload: str = "",
    declared_markers: Sequence[str] = (),
    *,
    baseline_body: str | None = None,
    extra_indicators: Sequence[str] = (),
) -> LfiVerdict:
    """LFI 命中判定：清单声明标记 → 系统/配置文件特征 → 标记类/受限正文兜底。

    - 比较域先经 `residual_text`（HTML 反转义 + 空白折叠 + 剔除回显载荷），
      大小写不敏感；`declared_markers` 与通用表是叠加关系：声明过的标记在
      `declared_markers` 为空时等价于不存在，回落到通用表；
    - 标记类返回（`flag{...}` 等）与受限正文形态（`key=[value]` 等）命中后，
      若 `baseline_body` 为 None 则返回 `needs_baseline=True`，由调用方补一次
      未注入请求后再判定；基线里已经存在同一串不算证据，避免正常页面文案
      或脚本内容造成误报。
    """
    residue = residual_text(body, (payload,) if payload else ())
    lowered = residue.lower()
    for raw_marker in declared_markers:
        marker = str(raw_marker or "").strip()
        if marker and marker.lower() in lowered:
            return LfiVerdict(
                True, f"命中清单声明标记「{marker}」", marker, "declared")
    for marker in tuple(extra_indicators) + tuple(LFI_GENERIC_INDICATORS):
        if marker and marker.lower() in lowered:
            return LfiVerdict(
                True, f"命中系统/配置文件特征「{marker}」", marker, "indicator")

    candidates: list[tuple[str, str, str]] = [
        (m.group(0), "标记类返回", "generic")
        for m in LFI_FLAG_PATTERN.finditer(residue)
    ]
    candidates += [
        (m.group(0), "受限正文形态", "restricted")
        for m in LFI_RESTRICTED_PAIR_PATTERN.finditer(residue)
    ]
    if candidates:
        token, label, kind = candidates[0]
        if baseline_body is None:
            return LfiVerdict(
                False,
                f"响应含{label}「{token}」，需与未注入基线比对后才能作为证据",
                token, kind, needs_baseline=True,
            )
        base_residue = residual_text(
            baseline_body, (payload,) if payload else ())
        base_lowered = base_residue.lower()
        for token, label, kind in candidates:
            if token.lower() in base_lowered:
                continue
            return LfiVerdict(
                True,
                f"命中{label}「{token}」（未注入基线中不存在）",
                token, kind,
            )
        token, label, _kind = candidates[0]
        return LfiVerdict(
            False, f"{label}「{token}」在未注入基线中已存在，不构成证据")
    return LfiVerdict(False, "未命中系统文件或受限内容标记")


@dataclass(frozen=True)
class DeserVerdict:
    """反序列化判定结果。

    `parsed` / `rejected` / `content_echoed` 三个中间结论都返回，是为了让
    claim 能如实写出"凭什么"——只给一个 matched 布尔值时，复核者无法区分
    "合法流被解析了"与"损坏流恰好也被拒"，而这两件事的证据力完全不同。
    """

    matched: bool
    reason: str
    parsed: bool = False
    rejected: bool = False
    content_echoed: bool = False


def parse_error_hit(body: str, signatures: Sequence[str]) -> str | None:
    """响应里是否出现"反序列化器自己报的错"；命中则返回命中的特征。

    只匹配解析器异常，不匹配 `error` / `invalid` / `exception` 这类泛化词：
    正常页面的表单校验、参数提示里到处都是，拿它们当证据等于把"页面有错误
    提示"判成"端点反序列化了我的字节"。
    """
    lowered = _normalized(body).lower()
    for signature in signatures:
        if signature.lower() in lowered:
            return signature
    return None


def deserialization_verdict(
    *,
    language: str,
    valid_status: int,
    valid_body: str,
    corrupt_status: int,
    corrupt_body: str,
    parse_errors: Sequence[str],
    valid_replay: tuple[int, str] | None = None,
    corrupt_replay: tuple[int, str] | None = None,
    echoed: Sequence[str] = (),
    sentinel: str = "",
    label: str = "反序列化响应",
) -> DeserVerdict:
    """差分判定：合法流被解析、同构损坏流被拒。

    为什么是差分而不是特征匹配：特征匹配只能证明"响应里有某个词"，而这个词
    可能来自回显、页脚、错误页模板。这里比较的是同一端点对**一对只差一处
    结构损坏**的载荷的反应——只有真的把字节交给反序列化器，才会出现
    "合法流正常处理、损坏流解析报错"这个差别。

    复验与别处同规格：两次发送必须给出同样的状态码与响应体，否则页面本身在变，
    任何差异都不能当证据（宁可漏报）。

    返回的 `content_echoed` 是加强证据，不是必要条件：对象里的哨兵只在
    **合法流被解析之后**才可能出现在响应里，所以要求它出现在合法流响应、
    不出现在损坏流响应。回显型端点会把两个载荷原样打印（哨兵两边都有），
    因此不会因为"回显"被当成"解析"。
    """
    if valid_replay is not None and valid_replay != (valid_status, valid_body):
        return DeserVerdict(
            False,
            f"{label}不稳定：合法流重放结果不一致（{valid_status} → {valid_replay[0]}），"
            "该端点含动态内容，差异不可作为证据",
        )
    if corrupt_replay is not None and corrupt_replay != (corrupt_status, corrupt_body):
        return DeserVerdict(
            False,
            f"{label}不稳定：损坏流重放结果不一致（{corrupt_status} → {corrupt_replay[0]}），"
            "该端点含动态内容，差异不可作为证据",
        )

    valid_error = parse_error_hit(valid_body, parse_errors)
    parsed = valid_status < 400 and valid_error is None

    corrupt_error = parse_error_hit(corrupt_body, parse_errors)
    rejected = corrupt_status >= 400 or corrupt_error is not None

    content_echoed = bool(sentinel) and (
        sentinel in residual_text(valid_body, echoed)
        and sentinel not in residual_text(corrupt_body, echoed)
    )

    shape = (
        f"{language}：合法流 {valid_status}/{len(valid_body)} 字节，"
        f"损坏流 {corrupt_status}/{len(corrupt_body)} 字节"
    )
    if parsed and rejected:
        detail = (f"损坏流解析失败（{corrupt_error}）" if corrupt_error
                  else f"损坏流被拒（HTTP {corrupt_status}）")
        extra = "，且对象内容回显到响应（解析后取值）" if content_echoed else ""
        return DeserVerdict(
            True,
            f"{shape}；合法流被解析，{detail}{extra}——端点确实在反序列化攻击者可控的字节",
            parsed=True, rejected=True, content_echoed=content_echoed,
        )
    if not parsed:
        why = (f"合法流也被判解析失败（{valid_error}）" if valid_error
               else f"合法流返回 HTTP {valid_status}，未被正常处理")
        return DeserVerdict(False, f"{shape}；{why}，无法证明端点在反序列化", rejected=rejected)
    return DeserVerdict(
        False,
        f"{shape}；合法流被解析但损坏流同样被接受（无解析错误、HTTP {corrupt_status}），"
        "端点没有按序列化格式校验输入，差异不成立",
        parsed=True,
    )


def timing_verdict(
    baseline_ms: int,
    probe_ms: int,
    replay_ms: int,
    *,
    min_delay_ms: int = 800,
    multiple: int = 3,
) -> DiffVerdict:
    """时间型注入判定：只看耗时，不看响应长度。

    D5 的第二个来源是"回显的载荷自己让响应变长"——把它和基线的长度差当
    注入证据。时间型载荷的语义就是"让数据库多算一会儿"，所以判据只能是
    耗时：探测与重放都要显著超过基线，否则视为没有延迟。

    要求重放同样慢（而不是只慢一次），是为了排除偶发的网络抖动/冷启动。
    """
    baseline_ms = max(int(baseline_ms or 0), 1)
    threshold = max(int(min_delay_ms), baseline_ms * int(multiple))
    slow = min(int(probe_ms or 0), int(replay_ms or 0))
    if slow >= threshold:
        return DiffVerdict(
            True,
            f"响应耗时 {probe_ms}/{replay_ms}ms，均超过阈值 {threshold}ms"
            f"（基线 {baseline_ms}ms），且两次一致",
        )
    return DiffVerdict(
        False,
        f"响应耗时 {probe_ms}/{replay_ms}ms 未达阈值 {threshold}ms"
        f"（基线 {baseline_ms}ms），不构成时间型证据",
    )


def config_signatures_for(path: str) -> tuple[str, ...]:
    """按请求路径选择敏感文件特征；未知路径回落到通用特征。"""
    lowered = path.lower()
    for key, markers in CONFIG_SIGNATURES.items():
        if key in lowered:
            return markers
    return CONFIG_DEFAULT_SIGNATURES


# ========================================================================
# v1.1.0 载荷库：所有载荷形态单点定义，检测器与攻击函数共用。
#
# 每条载荷自带 signal_tag，规则 Agent 按候选 claim 中的信号词选变体。
# 新增形态只改这里 + 对应检测器循环，判定口径仍只用本文件的 verdict 函数。
# ========================================================================

# SQLi：错误型 + 布尔型（v1.0.2 已有）+ 联合查询 + 堆叠 + 时间型。
# 时间型用 SQLite 的 randomblob 制造真实计算延迟，不依赖特定数据库的 SLEEP。
SQLI_UNION_PAYLOAD = "' UNION SELECT 1,2,3-- "
SQLI_STACK_PAYLOAD = "'; SELECT 1-- "
SQLI_TIME_PAYLOAD = "' AND (SELECT count(*) FROM (SELECT randomblob(2000000)))-- "
SQLI_PAYLOAD_VARIANTS: tuple[tuple[str, str, str], ...] = (
    ("错误", SQLI_ERROR_PAYLOAD, "裸引号触发数据库语法错误"),
    ("布尔", SQLI_TRUE_PAYLOAD, "恒真条件导致结果集扩大"),
    ("联合", SQLI_UNION_PAYLOAD, "UNION 追加可控结果集"),
    ("堆叠", SQLI_STACK_PAYLOAD, "分号后追加第二条语句"),
    ("时间", SQLI_TIME_PAYLOAD, "重计算制造可观测延迟"),
)

# XSS：非执行型金丝雀。含尖括号/事件属性形态但不加载脚本、不执行动作，
# 因此"未转义反射"是可判定的，而验证攻击依旧只读。
XSS_CANARIES: tuple[tuple[str, str, str], ...] = (
    ("反射", "wvxss7k<svg>", "裸标签反射"),
    ("事件", "wvxss7k<img src=x onerror=WVX7>", "事件处理器属性反射"),
    ("编码", "wvxss7k&#60;svg&#62;", "HTML 实体形态反射"),
    ("javascript", "wvxss7k<a href=javascript:WVX7>x</a>", "javascript: 伪协议反射"),
)

# LFI：路径穿越编码变体。靶场用 posixpath.normpath，所以只有真正逃出根目录
# 的载荷会命中；编码变体在真实服务器上才有意义。
LFI_PAYLOAD_VARIANTS: tuple[tuple[str, str], ...] = (
    ("路径", "../../../../etc/passwd", "标准穿越"),
    ("编码", "..%2f..%2f..%2f..%2fetc%2fpasswd", "URL 编码穿越"),
    ("双重编码", "..%252f..%252f..%252fetc%252fpasswd", "双重 URL 编码穿越"),
    ("路径", "....//....//....//etc/passwd", "冗余点穿越"),
)

# 配置泄露扩展路径（仍是静态路径探测，命中仍用 content_verdict）。
CONFIG_EXTRA_PATHS: tuple[str, ...] = (
    "/.git/config", "/web.config", "/phpinfo.php", "/backup.sql",
    "/.htpasswd", "/WEB-INF/web.xml", "/actuator/env",
)

# 新增类型的判定特征（服务端/认证/模板/反序列化）。
# 特征词必须是"只有真被处理后才会出现"的短语：
# - 不再用 `groups=`（任何用户管理页/文档都有），也不用裸 `admin`（导航栏常见）；
# - 不再用载荷自身的表达式 `7*7`（回显里必然出现），也不用载荷里的文件路径。
SSRF_MARKERS = ("root:x:0:0:", "instance-id", "aws_access_key")
CMDI_MARKERS = ("uid=", "gid=", "root:x:0:0:")
XXE_MARKERS = ("root:x:0:0:",)
CORS_MARKERS = ("access-control-allow-origin",)
JWT_MARKERS = ('"role":"admin"', '"role": "admin"', '"role":"administrator"')
REDIRECT_MARKERS = ("location:",)
# SSTI 的特征是"求值结果与标记连在一起"：`wvxss7k{{7*7}}` 被 Jinja 渲染后得到
# `wvxss7k49`。只写 `49` 会把价格 49.00、编号 49 都算成命中（v1.1.0 的 D2）。
# 空格形态一并接受：模板里 `{{ q }}` 与相邻文本之间可能插入空白。
SSTI_EVALUATED = "wvxss7k49"
SSTI_MARKERS = (SSTI_EVALUATED, "wvxss7k 49")
# 反序列化不再用"响应里出现 administrator"这类特征词判定（v1.1.3）。
# 那个判据的两个毛病：`administrator` 可能出现在任何说明页/文档页上；而真正的
# 判据应当来自"合法流被解析、同构损坏流被拒"的差分。见 `deserialization_verdict`
# 与 `contracts/deser.py`。


def path_signatures_for(url: str) -> tuple[str, ...]:
    """按完整 URL 选敏感路径特征（v1.1.0 新增类型共用）。"""
    lowered = (url or "").lower()
    if "actuator" in lowered:
        return ("management", "env", "spring")
    if "web-inf" in lowered:
        return ("<web-app", "servlet")
    if ".htpasswd" in lowered:
        return (":$apr1$", ":$2y$", ":{sha}")
    return CONFIG_DEFAULT_SIGNATURES


def is_merely_reflected(body: str, payload: str, *, min_len: int = 4) -> bool:
    """判断"载荷是否只是被回显"（v1.1.0 误报根因，v1.1.1 修转义绕过）。

    服务端类/模板类探测的载荷里自带 `169.254.169.254`、`7*7`、
    `wvxss7k` 等标记。如果页面只是把参数输出，这些标记会原样出现在响应里，
    content_verdict 就会误判为"服务端真的解析了它"。

    v1.1.0 只比较原文，站点做 HTML 转义后原文不再出现，判据失效——于是
    XXE/JWT 在安全站点上被"确认"。现在两侧都先反转义并折叠空白：
    转义与未转义的回显被同等识别。对超长载荷再退化为"按片段比较"，
    覆盖服务端在回显中插入标签/换行的形态。

    判据：载荷（或它的全部长片段）出现在响应中 → 视为仅回显，不构成证据。
    真正被解析时响应里应出现**求值结果**或服务端内容，而不是载荷原文。
    """
    if not payload or len(payload) < min_len:
        return False
    body_n = _normalized(body)
    payload_n = _normalized(payload)
    if payload_n and payload_n in body_n:
        return True
    fragments = [part for part in payload_n.split(" ") if len(part) >= 8]
    return len(fragments) >= 2 and all(part in body_n for part in fragments)
