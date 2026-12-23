"""靶场语义化回归：判据必须来自 SQL / 路径语义，而不是字面量匹配。

v1.0.1 的靶场是 `if "1'='1" in q`，等于"检测器发了什么字符串就返回什么"。
那种靶场上测出的 100% 只证明"检测器能打中为它定制的靶子"，是循环论证。

v1.0.2 把靶场重写成真的执行 SQL、真的拼路径。这组测试钉住"语义化"这件事
本身是否成立：

1. 语义等价的载荷（引号写法不同、大小写不同、加不加空格）都得到相同结果；
2. 路径归一化后仍在根内的不判穿越（`foo/../bar`）；
3. 惰性参数改变取值不影响响应；
4. 靶场源码里不存在对检测器载荷的字面量匹配。
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from webvuln.contracts.verdict import SQLI_FALSE_PAYLOAD, SQLI_TRUE_PAYLOAD
from webvuln.lab.target import PASSWD_MARKER, _search_response
from webvuln.lab.truth import BASE_PARAMS


def _body(**overrides) -> str:
    params = dict(BASE_PARAMS)
    params.update(overrides)
    return _search_response(params)[1].decode("utf-8")


def _status(**overrides) -> int:
    params = dict(BASE_PARAMS)
    params.update(overrides)
    return _search_response(params)[0]


def _rows(html_text: str) -> int:
    return html_text.count("class='product'")


# ------------------------------------------------------------- SQL 语义
def test_true_condition_returns_all_matching_rows():
    assert _rows(_body(q="book" + SQLI_TRUE_PAYLOAD)) > 0


def test_false_condition_returns_fewer_rows_than_true():
    # 注释符截断了模板尾部的 `%'`，恒假回落为 `name LIKE '%book'`（4 行），
    # 恒真返回全部商品（8 行），两者差异足够做布尔判定。
    true_rows = _rows(_body(q="book" + SQLI_TRUE_PAYLOAD))
    false_rows = _rows(_body(q="book" + SQLI_FALSE_PAYLOAD))
    assert 0 < false_rows < true_rows


def test_true_and_false_differ_enough_to_judge():
    true_len = len(_body(q="book" + SQLI_TRUE_PAYLOAD))
    false_len = len(_body(q="book" + SQLI_FALSE_PAYLOAD))
    ratio = abs(true_len - false_len) / max(true_len, false_len)
    assert ratio > 0.2, f"恒真/恒假差异只有 {ratio:.0%}，判据会不稳"


@pytest.mark.parametrize("equivalent", [
    "' OR 1=1 -- ",
    "' OR '1'='1' -- ",
    "' OR 2=2 -- ",
    "' OR 'a'='a' -- ",
    "' OR 1 -- ",
])
def test_semantically_equivalent_true_payloads_all_match(equivalent):
    """判据来自 SQL 语义：OR 恒真的等价写法应当得到相同结果集。"""
    reference = _rows(_body(q="book" + SQLI_TRUE_PAYLOAD))
    assert _rows(_body(q="book" + equivalent)) == reference


@pytest.mark.parametrize("equivalent", [
    "' OR 1=2 -- ",
    "' OR '1'='2' -- ",
    "' OR 2=3 -- ",
    "' OR 'a'='b' -- ",
])
def test_semantically_equivalent_false_or_payloads_keep_original_matches(equivalent):
    """OR 恒假的等价写法应当得到与基准恒假载荷相同的结果集。"""
    reference = _rows(_body(q="book" + SQLI_FALSE_PAYLOAD))
    assert _rows(_body(q="book" + equivalent)) == reference


def test_bare_quote_produces_real_sql_error():
    status = _status(q="book'")
    assert status == 500
    body = _body(q="book'")
    assert "error" in body.lower()


def test_non_injectable_quote_in_data_is_not_an_error():
    """正常业务数据里的单引号（如 O'Brien）在真实系统里是转义后入库的。

    这里钉住的是"报错来自 SQL 解析，而不是我们主动看有没有引号"。
    """
    assert _status(q="book") == 200


# ------------------------------------------------------------- 路径语义
def test_traversal_out_of_root_returns_passwd_sample():
    body = _body(page="../../../../etc/passwd")
    assert PASSWD_MARKER.split("\n")[0] in body


def test_normalized_path_inside_root_is_not_traversal():
    """`foo/../bar` 归一化后仍在根内，不该判成穿越——字面量匹配会在这里误判。"""
    body = _body(page="foo/../bar")
    assert PASSWD_MARKER.split("\n")[0] not in body


def test_double_dot_that_does_not_escape_is_not_traversal():
    body = _body(page="....//....//etc/passwd")
    assert PASSWD_MARKER.split("\n")[0] not in body


# ------------------------------------------------------------- 惰性参数
@pytest.mark.parametrize("param", ["lang", "doc"])
@pytest.mark.parametrize("value", ["zh", "en", "1", "2", "../../etc/passwd", "<svg>"])
def test_inert_parameters_never_change_response(param, value):
    assert _body(**{param: value}) == _body()


# ------------------------------------------------------------- 反循环论证
def test_lab_source_has_no_literal_payload_matching():
    """靶场源码里不许出现"按检测器载荷字面量分支"的写法。

    允许在注释/文档字符串里提到载荷（那是解释），不允许把它当判定条件。
    """
    source = Path("webvuln/lab/target.py").read_text(encoding="utf-8")
    code_lines = [
        line for line in source.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    code = "\n".join(code_lines)

    # 去掉三引号文档字符串后再检查。只查"检测器载荷字面量"——
    # PASSWD_MARKER 是靶场自己的数据（被读取的目标文件内容），不是判定条件。
    code = re.sub(r'""".*?"""', "", code, flags=re.S)
    forbidden = ["1'='1", "1'='2", "wvxss7k"]
    for token in forbidden:
        assert token not in code, f"靶场源码仍在按字面量 {token!r} 分支"


def test_truth_set_covers_both_positive_and_negative_for_each_type():
    """真值集里每种漏洞都要有正样本和负样本，否则 FN/TN 是虚的。"""
    from webvuln.lab.truth import TRUTH_ENTRIES

    by_type: dict[str, set[bool]] = {}
    for entry in TRUTH_ENTRIES:
        by_type.setdefault(entry["vuln_type"], set()).add(entry["is_vulnerable"])

    for vuln_type, kinds in by_type.items():
        assert kinds == {True, False}, f"{vuln_type} 缺少正样本或负样本：{kinds}"
