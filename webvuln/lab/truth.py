"""离线靶场的真值表：由靶场源码（`lab/target.py`）逐条推出，不由平台结论反推。

填写规则（与 `eval/truth-set.md` 一致）：
- `is_vulnerable=True` 的条目，必须在靶场源码里找得到"为什么存在"的依据；
- `is_vulnerable=False` 的条目，必须是扫描器**真的会探到**的位置（否则 TN 没有意义）；
- `parameter` 留空表示"该路径整体"，非空表示"只针对这个参数"。
"""
from __future__ import annotations

import json

BENCHMARK = "lab"

# endpoint 用路径片段（"/"），与检测器给出的完整 URL 做"包含"匹配
TRUTH_ENTRIES = [
    # ---- 正样本：靶场源码里确实有洞 ----
    {"vuln_type": "sqli", "endpoint": "/", "parameter": "q", "is_vulnerable": True,
     "notes": "q 直接拼进 SQL：裸引号 500 + 恒真/恒假响应长度差显著"},
    {"vuln_type": "xss", "endpoint": "/", "parameter": "q", "is_vulnerable": True,
     "notes": "q 原样回显，未做 HTML 转义"},
    {"vuln_type": "lfi", "endpoint": "/", "parameter": "page", "is_vulnerable": True,
     "notes": "page 直接当文件路径拼接，注入 .. 即返回口令文件特征"},
    {"vuln_type": "idor", "endpoint": "/", "parameter": "id", "is_vulnerable": True,
     "notes": "id 直接映射对象且不校验归属，1 与 2 的响应体量差异明显"},
    {"vuln_type": "config", "endpoint": "/.git/HEAD", "parameter": "", "is_vulnerable": True,
     "notes": "版本库元数据可公开读取，返回 200 且含 ref:"},

    # ---- 负样本：会被探到，但确实没有洞 ----
    {"vuln_type": "sqli", "endpoint": "/", "parameter": "lang", "is_vulnerable": False,
     "notes": "lang 参数完全惰性，不参与任何拼接"},
    {"vuln_type": "xss", "endpoint": "/", "parameter": "lang", "is_vulnerable": False,
     "notes": "lang 不回显"},
    {"vuln_type": "lfi", "endpoint": "/", "parameter": "lang", "is_vulnerable": False,
     "notes": "lang 不参与文件路径拼接"},

    # 非定制负样本（v1.0.1）：页面正文出现 "MySQL"/"SQLite" 是技术文档的常态，
    # 不是漏洞证据。检测器若按关键字判错，会在这里产出误报。
    # v1.0.2 起靶场不再有专门的"文档分支"（那会让所有请求都被它吞掉），
    # 数据库字样改由默认页的侧栏与页脚承担；doc 退化为纯惰性参数。
    {"vuln_type": "sqli", "endpoint": "/", "parameter": "doc", "is_vulnerable": False,
     "notes": "doc 不参与任何拼接；默认页侧栏与页脚含 MySQL/SQLite 字样（关键字误报陷阱）"},
    {"vuln_type": "xss", "endpoint": "/", "parameter": "doc", "is_vulnerable": False,
     "notes": "doc 的值不参与任何输出"},
    {"vuln_type": "lfi", "endpoint": "/", "parameter": "doc", "is_vulnerable": False,
     "notes": "doc 不参与文件路径拼接"},
    {"vuln_type": "idor", "endpoint": "/", "parameter": "doc", "is_vulnerable": False,
     "notes": "doc 是数字型参数（会被 IDOR 探到），但取值不影响查询"},

    {"vuln_type": "config", "endpoint": "/.DS_Store", "parameter": "", "is_vulnerable": False,
     "notes": "检测器会探该路径，靶场返回 404"},
    {"vuln_type": "config", "endpoint": "/.env", "parameter": "", "is_vulnerable": False,
     "notes": "检测器会探该路径，靶场返回 404（真实站点的 .env 通常也不可读）"},
    {"vuln_type": "config", "endpoint": "/server-status", "parameter": "", "is_vulnerable": False,
     "notes": "检测器会探该路径，靶场返回 404"},
]

# 靶场被扫描时的基础参数：q/page/id 是可注入参数，lang 与 doc 是惰性对照参数。
# `doc` 取数字值是为了让 IDOR 检测器真的会去探它（其 alt() 只处理数字或含
# id/user/doc 等提示词的参数）——否则这条负样本永远不会被探到，TN 是虚的。
BASE_PARAMS = {"q": "book", "page": "home", "id": "1", "lang": "zh", "doc": "1"}

# 期望指标（用于自检：实测与期望不一致就说明靶场或检测器有回归）。
#
# v1.1.2（健康项 2.2）：TP/TN 不再手填，改由真值表算出——它们本来就是
# "正样本条数"与"负样本条数"的算术结果，手填只会在扩容真值集时忘改。
# FP/FN 保持字面 0 是**设计声明**而非计算值：完美扫描下误报与漏报都应为 0，
# 一旦靶场或检测器回归，实测值会偏离这两个 0，测试才会变红。若把 0 也"算"出来，
# 就等于用真值表证明真值表，测试就失去意义了。
def _expected_from_truth(entries: list[dict]) -> dict[str, int]:
    positives = sum(1 for entry in entries if entry["is_vulnerable"])
    negatives = len(entries) - positives
    return {"TP": positives, "FP": 0, "FN": 0, "TN": negatives}


EXPECTED = _expected_from_truth(TRUTH_ENTRIES)


def write_truth_file(path: str) -> str:
    """把真值表写成可被 `truth-load` 直接导入的 JSON。"""
    payload = {
        "benchmark": BENCHMARK,
        "source": "webvuln/lab/target.py（源码级真值，非平台结论反推）",
        "entries": TRUTH_ENTRIES,
    }
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=2)
    return path
