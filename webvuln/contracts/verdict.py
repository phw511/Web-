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
