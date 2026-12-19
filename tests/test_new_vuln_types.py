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
        # v1.1.5：8 个参数 × 全量检测器远超正式样本的 50 次上限；本用例验证的是
        # 检测器语义，不是预算强制，故显式放宽（预算强制见 test_budget.py）
        max_attack_requests_per_target=2000,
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
        # v1.1.3：反序列化改用合法序列化流的差分判定后，这一类也能确认了
        VulnType.DESER,
    ):
        assert expected.value in types, (
            f"{expected.value} 未报，实到 {types}；请求数={len(transport.requests)}")


def test_really_deserializable_payload_is_confirmed(tmp_path):
    """站点对"真的能被反序列化的对象"按内容回应（不是见谁都回管理员会话）。

    这条用例原本是 v1.1.2 那段 xfail 的反证。现在检测器自己就发合法流，
    它变成对站点模型的独立检查：只有对象里真的带 `role=administrator`
    才会得到管理员会话——判定不再依赖端点无条件回一句话。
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
