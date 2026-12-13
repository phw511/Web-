"""v1.1.0 新增 8 类漏洞的检测与验证测试。

每类只验证两件事：
1. 服务端真的解析载荷时 → 检测器报候选；
2. 载荷仅被原样回显时 → 不报（这是 v1.1.0 踩过的误报根因）。

## v1.1.2（健康项 1.4）：桩换成语义站点

原来这里的 `_VulnTransport` 是一个按载荷子串分支的桩：

    if "169.254.169.254" in q: 返回 instance-id
    if q == XXE_PAYLOAD: 返回口令文件
    if "| id" in q or "; id" in q: 返回 uid=...

也就是说"报出 8 类漏洞"这件事，完全由桩自己决定——扫描器只是把桩写好的
剧本又念了一遍。同一个参数 `q` 当然不可能同时是 SQL 注入、URL 抓取目标、
XML 文档、shell 命令行和 JWT。

现在改为按参数声明语义的站点（`webvuln/lab/semantic_site.py`）：每类漏洞占一个
**真的会那样处理输入**的参数，站点按语义求值。于是"8 类都报出来"变成了一个
有信息量的结论：扫描器能在真实语义下把每一类都认出来。
"""
from __future__ import annotations

import pytest

from webvuln.config import Settings
from webvuln.container import Container
from webvuln.lab.semantic_site import SemanticSite
from webvuln.models.schemas import Role, VulnType

# 每个参数在服务端"真的做什么"——这是站点模型的全部配置
VULN_PARAMS: dict[str, str] = {
    "ext": "ssrf",            # 当 URL 抓取
    "xml": "xml",             # 当 XML 解析
    "token": "jwt_none",      # 当 JWT 校验（信任 alg=none）
    "tpl": "template",        # 当模板渲染
    "next": "redirect",       # 当跳转目标
    "cmd": "shell",           # 当命令行解释
    "data": "deserialize",    # 当反序列化输入
}

BASE_PARAMS: dict[str, str] = {"q": "book", **{name: "" for name in VULN_PARAMS}}


def _container(tmp_path, transport) -> tuple[Container, object]:
    settings = Settings(
        db_path=str(tmp_path / "app.db"),
        evidence_dir=str(tmp_path / "evidence"),
        jwt_secret="test-only-secret-0123456789abcdef",
    )
    c = Container(settings)
    c.gateway.transport = transport
    c.users.create("admin", "admin123", Role.ADMIN)
    c.users.create("sub", "subpass1", Role.SUBMITTER)
    reg = c.authorizer.submit_target(
        "sub", "http://newvuln.example.com", ["/"], dict(BASE_PARAMS), "新类型测试")
    c.authorizer.approve_target("admin", reg.id, "ok")
    return c, reg


def _scanned_types(c: Container, reg) -> set[str]:
    result = c.pipeline.run_scan(reg.id, "sub")
    return {row["vuln_type"] for row in c.db.query(
        "SELECT vuln_type FROM candidates WHERE scan_id=?", (result["scan_id"],))}


def test_new_detectors_report_real_vulns(tmp_path):
    transport = SemanticSite(dict(VULN_PARAMS), cors="reflect")
    c, reg = _container(tmp_path, transport)
    types = _scanned_types(c, reg)

    for expected in (
        VulnType.SSRF, VulnType.XXE, VulnType.JWT, VulnType.SSTI,
        VulnType.CORS, VulnType.REDIRECT, VulnType.CMDI,
    ):
        assert expected.value in types, (
            f"{expected.value} 未报，实到 {types}；请求数={len(transport.requests)}")


@pytest.mark.xfail(
    strict=True,
    reason=(
        "已知限制（v1.1.2 记录）：反序列化检测器发的是标记串（wvxss7k__reduce__），"
        "不是合法的 pickle / Java 序列化对象，真实反序列化端点只会回「格式错误」。"
        "语义站点如实返回 400，因此这一类在当前载荷下无法被确认——历史命中"
        "来自按标记串分支的桩。修法是让检测器构造对应语言的有效序列化对象，"
        "属独立改造项（需引入序列化构造与 gadget 白名单设计）。"
    ),
)
def test_deser_detector_can_confirm_on_semantic_site(tmp_path):
    transport = SemanticSite(dict(VULN_PARAMS), cors="reflect")
    c, reg = _container(tmp_path, transport)
    assert VulnType.DESER.value in _scanned_types(c, reg)


def test_really_deserializable_payload_is_confirmed(tmp_path):
    """反证：站点模型不是"永远报不出反序列化"的空壳。

    换成一个**真的**能被反序列化的对象（受限 Unpickler 只认基础类型），
    站点就会按对象内容返回管理员会话——这与检测器的标记载荷是否"命中"
    是两件事，正好说明前面的 xfail 是检测器的限制，不是站点模型的缺陷。
    """
    import pickle

    transport = SemanticSite({"data": "deserialize"})
    payload = pickle.dumps({"role": "administrator", "user": "attacker"})
    from webvuln.models.schemas import HttpSpec

    response = transport.send(HttpSpec(url="http://newvuln.example.com",
                                       params={"data": payload.decode("latin-1")}))
    assert response.status_code == 200
    assert "administrator session granted" in response.body


def test_reflect_only_does_not_report(tmp_path):
    """只回显、不解析的站点：六类服务端/认证/模板问题都不得报。"""
    transport = SemanticSite({"q": "echo"}, echo_style="escape", cors="whitelist")
    c, reg = _container(tmp_path, transport)
    types = _scanned_types(c, reg)

    for false_positive in (VulnType.SSRF, VulnType.XXE, VulnType.JWT,
                           VulnType.SSTI, VulnType.DESER, VulnType.CORS):
        assert false_positive.value not in types


def test_is_merely_reflected_boundary():
    from webvuln.contracts.verdict import is_merely_reflected
    payload = "wvxss7k{{7*7}}"
    assert is_merely_reflected(f"<p>{payload}</p>", payload)
    assert not is_merely_reflected("<p>49</p>", payload)   # 求值后不回显原文
    assert not is_merely_reflected("hello", payload)
