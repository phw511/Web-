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

from dataclasses import dataclass
from typing import Sequence

# ---- SQL 注入探测载荷（检测器与攻击函数共用，不许各写一份） ----
SQLI_ERROR_PAYLOAD = "'"
SQLI_TRUE_PAYLOAD = "' AND '1'='1' -- "
SQLI_FALSE_PAYLOAD = "' AND '1'='2' -- "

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


def content_verdict(
    body: str,
    markers: Sequence[str],
    *,
    label: str = "响应",
) -> DiffVerdict:
    """判定响应体是否包含指定特征短语（大小写不敏感）。"""
    lowered = body.lower()
    for marker in markers:
        if marker.lower() in lowered:
            return DiffVerdict(True, f"{label}命中特征「{marker}」")
    return DiffVerdict(False, f"{label}未命中任何已知特征")


def error_keyword_verdict(body: str) -> DiffVerdict:
    """数据库报错特征判定：只有报错语句本身算证据。"""
    return content_verdict(body, ERROR_KEYWORDS, label="错误型响应")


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
SSRF_MARKERS = ("root:x:0:0:", "169.254.169.254", "instance-id", "aws_access_key")
CMDI_MARKERS = ("uid=", "gid=", "groups=", "root:x:0:0:")
XXE_MARKERS = ("root:x:0:0:", "<!ENTITY", "file:///etc/passwd")
CORS_MARKERS = ("access-control-allow-origin",)
JWT_MARKERS = ("admin", "administrator", "\"role\":\"admin\"")
REDIRECT_MARKERS = ("location:",)
SSTI_MARKERS = ("49", "7*7", "wvxss7k")
DESER_MARKERS = ("admin", "administrator", "rce", "wvxss7k")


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


def is_merely_reflected(body: str, payload: str, *, min_len: int = 8) -> bool:
    """判断"证据标记是否只是被原样回显"（v1.1.0 误报根因）。

    服务端类/模板类探测的载荷里自带 `169.254.169.254`、`7*7`、
    `wvxss7k` 等标记。如果页面只是把 q 参数原样输出（靶场的 XSS 洞），
    这些标记会原样出现在响应里，content_verdict 就会误判为"服务端真的
    解析了它"。这是 v1.0.1 `config_probe` 把 `=` 当特征的同类错误。

    判据：载荷足够长且原样出现在响应中 → 视为仅回显，不构成证据。
    真正被解析时响应里应出现**求值结果**（49）或服务端内容，而不是
    载荷原文。页面同时对载荷做了转义时本函数返回 False，交给后续判定。
    """
    if not payload or len(payload) < min_len:
        return False
    return payload in (body or "")
