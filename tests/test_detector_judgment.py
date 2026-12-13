"""检测器判定逻辑自测（章节03第 11--12 页：判定办法也要能抓住已知错误）。

与 test_state_machine 的端到端测试分工：这里只回答"给定已知响应，
检测器判定对不对"；端到端测试回答"真实调用链下输出什么"。
两类检查互相不可替代，共同底线是不修改样例标准来凑通过。

v1.1.1（D2）起覆盖**全部 13 类**检测器，每类两个方向：
- 已知漏洞必须命中（漏报是能力问题）；
- 已知安全不得误报（误报是可信度问题，比漏报更伤）。
另有 S1–S3 三个"安全站点"形态（HTML 转义回显 / URL 编码回显 / 带换行缩进
回显）：这类站点会把载荷原样吐出来，v1.1.0 正是把它们判成了 XXE 与 JWT。

## v1.1.2（健康项 1.3 / 4.1）：站点模型改为按语义求值

此前每个用例都自带一个 `_Gateway(fn)`，`fn` 里按检测器发出的**载荷原文**分支
（`if "'1'='2" in q`）。那种桩有一个致命逻辑后果：检测器命中只证明"它找到了
自己刚发出去的字符串"，与"站点真的有洞"无关——项目自己在
`webvuln/lab/target.py` 里已把这个模式写成反面教材，测试层却一直没跟上。

现在每个用例改用 `webvuln/lab/semantic_site.py` 的语义站点：SQL 真的进 SQLite、
路径真的过 `normpath`、XML 真的过 expat、模板真的算表达式、JWT 真的解声明。
断言部分**一字未改**，因为断言才是规格；站点模型才是被修的那一层。
任何语义等价的载荷都会得到同样结论，这才是"判定能力"的证据。
"""
from __future__ import annotations

import pytest

from webvuln.detector.auth_config import CORSDetector, JWTDetector, RedirectDetector
from webvuln.detector.config import ConfigExposureDetector
from webvuln.detector.idor import IDORDetector
from webvuln.detector.lfi import LFIDetector
from webvuln.detector.server_side import CmdIDetector, SSRFDetector, XXEDetector
from webvuln.detector.sqli import SQLiDetector
from webvuln.detector.template_deser import DeserDetector, SSTIDetector
from webvuln.detector.xss import XSSDetector
from webvuln.lab.semantic_site import SemanticSite
from webvuln.models.schemas import (
    HttpSpec, TargetRegistration, VulnType, now_iso,
)


def _target() -> TargetRegistration:
    return TargetRegistration(id="t1", url="http://t.example.com",
                              submitted_by="sub1", submitted_at=now_iso())


def _base() -> HttpSpec:
    return HttpSpec(url="http://t.example.com", params={"q": "book"})


def _run(detector, site, *, params=None, target=None):
    """用语义站点跑一次检测。

    站点本身就是 `gateway`：它有和出口层一致的 `send(spec)`，但只做进程内的
    语义求值，不开 socket。
    """
    return detector.detect(
        site, target or _target(),
        HttpSpec(url=site.base_url, params=dict(params or {"q": "book"})),
        "s1",
    )


def _types(cands):
    return {c.vuln_type for c in cands}


# ---- SQLi：已知漏洞必须命中，已知安全必须不命中 ----

def test_sqli_known_vulnerable_hit():
    # q 真的拼进 SQLite：裸引号产生真实语法错误（500）
    cands = _run(SQLiDetector(), SemanticSite({"q": "sql"}))
    assert len(cands) == 1
    assert cands[0].vuln_type == VulnType.SQLI
    assert "错误型信号" in cands[0].claim      # 判定依据写进 claim，可核查


def test_sqli_known_safe_no_false_positive():
    # 站点对 q 完全惰性：不拼 SQL、不回显
    assert _run(SQLiDetector(), SemanticSite()) == []


def test_sqli_error_only_without_boolean_still_hit():
    # 仅错误型信号、无长度差也应命中（已知错误的另一形态）
    candid = _run(SQLiDetector(), SemanticSite({"q": "sql"}))
    assert len(candid) == 1 and "错误型信号" in candid[0].claim


# ---- XSS：未转义反射命中，转义形态不报 ----

def test_xss_unescaped_reflection_hit():
    cands = _run(XSSDetector(), SemanticSite({"q": "echo"}))
    assert len(cands) == 1 and cands[0].vuln_type == VulnType.XSS


def test_xss_escaped_reflection_no_hit():
    # 已知安全输出：站点把输入做了 HTML 转义（这是真实缓解措施，不是桩的约定）
    site = SemanticSite({"q": "echo"}, echo_style="escape")
    assert _run(XSSDetector(), site) == []


# ---- LFI：路径穿越读到口令特征命中，正常响应不报 ----

def test_lfi_known_vulnerable_hit():
    # page 真的当相对路径拼进虚拟根，逃出根目录才读到口令文件样本
    cands = _run(LFIDetector(), SemanticSite({"q": "path"}))
    assert len(cands) == 1 and cands[0].vuln_type == VulnType.LFI


def test_lfi_known_safe_no_hit():
    assert _run(LFIDetector(), SemanticSite()) == []


# =====================================================================
# v1.1.1（D2）：13 类检测器的"必中 / 不误报"矩阵
#
# 每个用例都声明"这个参数在服务端真的做什么"，站点再按该语义求值。
# =====================================================================

# ---- 4. IDOR：相邻对象响应不同（疑似），参数无关则不报 ----

def test_idor_known_vulnerable_hit_as_suspected():
    # id 真的按主键取记录（Alice 与 Bob 的记录体量差异明显），且不校验归属
    cands = _run(IDORDetector(), SemanticSite({"id": "object_ref"}),
                 params={"id": "1"})
    assert len(cands) == 1
    # D3：单身份只能给"疑似"，claim 必须写明，不能暗示已确认
    assert "仅构成疑似" in cands[0].claim


def test_idor_public_directory_no_hit():
    """参数不影响内容的公开目录不是越权——换 id 内容一样就不能报。"""
    assert _run(IDORDetector(), SemanticSite(), params={"id": "1"}) == []


# ---- 5. 敏感文件暴露：只有该文件特有的内容才算 ----

def test_config_known_vulnerable_hit():
    site = SemanticSite(files={"/.git/HEAD": (200, "ref: refs/heads/main\n")})
    cands = _run(ConfigExposureDetector(), site, params={})
    assert cands and all(c.vuln_type == VulnType.CONFIG for c in cands)


def test_config_safe_site_returns_200_pages_but_no_signature():
    """所有路径都返回 200 的自定义错误页：含 class="x"，但不是泄露。"""
    site = SemanticSite(
        soft_404='<html><body class="error"><a href="/home">返回首页</a></body></html>')
    assert _run(ConfigExposureDetector(), site, params={}) == []


# ---- 6. SSRF ----

def test_ssrf_known_vulnerable_hit():
    # q 被当 URL 真的去抓取：指向云元数据地址时返回实例文档
    assert _types(_run(SSRFDetector(), SemanticSite({"q": "ssrf"}))) == {VulnType.SSRF}


def test_ssrf_safe_site_no_hit():
    assert _run(SSRFDetector(), SemanticSite()) == []


# ---- 7. 命令注入 ----

def test_cmdi_known_vulnerable_hit():
    # q 被当命令行解释：分隔符后的只读命令真的"执行"并回显输出
    assert _types(_run(CmdIDetector(), SemanticSite({"q": "shell"}))) == {VulnType.CMDI}


def test_cmdi_safe_site_echoing_payload_no_hit():
    """回显站点把 `; id` 原样打印：`uid=` 不在页面上，不能报。"""
    assert _run(CmdIDetector(), SemanticSite({"q": "echo"})) == []


# ---- 8. XXE ----

def test_xxe_known_vulnerable_hit():
    # q 被当 XML 解析：外部实体真的由解析器展开（解析器只给内置样本）
    assert _types(_run(XXEDetector(), SemanticSite({"q": "xml"}))) == {VulnType.XXE}


def test_xxe_safe_site_no_hit():
    assert _run(XXEDetector(), SemanticSite()) == []


# ---- 9. CORS ----

def test_cors_known_vulnerable_hit():
    assert _types(_run(CORSDetector(), SemanticSite(cors="reflect"))) == {VulnType.CORS}


def test_cors_whitelist_no_hit():
    assert _run(CORSDetector(), SemanticSite(cors="whitelist")) == []


# ---- 10. JWT ----

def test_jwt_known_vulnerable_hit():
    # 站点真的解令牌声明：alg=none 被接受，于是回显解出来的 role=admin
    assert _types(_run(JWTDetector(), SemanticSite({"q": "jwt_none"}))) == {VulnType.JWT}


def test_jwt_safe_site_echoing_token_no_hit():
    """站点把提交的令牌原样（还带转义）打印出来 ≠ 接受了 alg=none。"""
    site = SemanticSite({"q": "echo"}, echo_style="escape")
    assert _run(JWTDetector(), site) == []


# ---- 11. 开放重定向 ----

def test_redirect_known_vulnerable_hit():
    # 取值是外部绝对 URL → 站点真的以它为跳转目标
    assert _types(_run(RedirectDetector(), SemanticSite({"q": "redirect"}))) == {
        VulnType.REDIRECT}


def test_redirect_relative_location_no_hit():
    # 站点固定跳到站内相对路径，不跟随用户输入
    assert _run(RedirectDetector(), SemanticSite(fixed_redirect="/login")) == []


# ---- 12. SSTI ----

def test_ssti_known_vulnerable_hit():
    # 模型真的对表达式求值（{{7*7}} → 49），标记前缀随原文保留
    assert _types(_run(SSTIDetector(), SemanticSite({"q": "template"}))) == {
        VulnType.SSTI}


def test_ssti_page_with_number_49_only_no_hit():
    """页面本身出现 49（价格/编号）不能被当成模板求值。"""
    assert _run(SSTIDetector(), SemanticSite(extra_html="<p>¥49.00</p>")) == []


# ---- 13. 反序列化 ----

def test_deser_known_vulnerable_hit():
    """v1.1.3：检测器提交合法序列化流，这条不再需要 xfail。

    站点真的调 `pickle.loads` / `unserialize()` / `ObjectInputStream`：合法流
    被解析（200 + 对象内容），同构损坏流解析失败（500 + 该语言的异常文本）。
    差分成立 → 命中。而 v1.1.2 的标记载荷在同一个站点上只能得到 400，
    见下一条。
    """
    assert _types(_run(DeserDetector(), SemanticSite({"q": "deserialize"}))) == {
        VulnType.DESER}


def test_legacy_marker_payload_cannot_be_parsed():
    """反证：v1.1.2 用的标记串在任何语言的解析器下都不是合法流。

    它得到的 400 是"不认识的格式"，不是"解析失败"——这正是它当年无法在真实
    端点上确认的原因，也是判定必须走差分的原因。
    """
    from webvuln.contracts.verdict import parse_error_hit

    site = SemanticSite({"q": "deserialize"})
    resp = site.send(HttpSpec(url=site.base_url, params={"q": "wvxss7k__reduce__"}))
    assert resp.status_code == 400
    assert "unsupported payload" in resp.body
    assert parse_error_hit(resp.body, ("unpicklingerror", "error at offset",
                                       "invalid stream header")) is None


def test_deser_safe_page_mentioning_resource_no_hit():
    """`resource`/`source` 里都有 rce 子串：这类词不能当反序列化证据。"""
    site = SemanticSite(
        extra_html="<p>静态资源 resource 加载失败，请检查 source 配置</p>")
    assert _run(DeserDetector(), site) == []


# =====================================================================
# S1–S3：安全站点的三种"回显形态"
#
# v1.1.0 的误报就出在这里：载荷自带的特征词（file:///etc/passwd、admin、
# 7*7）出现在回显里，判定却把它当成"服务端解析了载荷"。
# =====================================================================

SAFE_SITE_MODES = {
    "S1_escape": "escape",        # 标准 HTML 转义
    "S2_urlencode": "urlencode",  # URL 编码后再回显
    "S3_multiline": "multiline",  # 保留原文，加换行与缩进
}

SERVER_AND_TEMPLATE_DETECTORS = [
    SSRFDetector(), CmdIDetector(), XXEDetector(), JWTDetector(),
    SSTIDetector(), DeserDetector(),
]


@pytest.mark.parametrize("mode", sorted(SAFE_SITE_MODES))
@pytest.mark.parametrize("detector", SERVER_AND_TEMPLATE_DETECTORS,
                         ids=[d.name for d in SERVER_AND_TEMPLATE_DETECTORS])
def test_safe_sites_echoing_input_never_report(detector, mode):
    site = SemanticSite({"q": "echo"}, echo_style=SAFE_SITE_MODES[mode])
    found = _run(detector, site)
    assert found == [], (
        f"{detector.name} 在 {mode} 回显站点上误报："
        f"{[c.claim for c in found]}")


# 健康项 4.1：原来这里用 `pytest.skip` 跳过 S3，于是报告里永久出现一条 skip，
# 而"S3 是真实 XSS"这个事实并没有被断言。现在按参数化排除：
# 该报的（S1/S2 转义回显）在这里断言不报，不该报的（S3 原样回显）在下一个用例
# 里正面断言"必须报"。
ESCAPED_ECHO_MODES = ("S1_escape", "S2_urlencode")


@pytest.mark.parametrize("mode", ESCAPED_ECHO_MODES)
def test_safe_sites_do_not_fire_xss(mode):
    """转义回显不是 XSS（S1/S2 都必须不报）。"""
    site = SemanticSite({"q": "echo"}, echo_style=SAFE_SITE_MODES[mode])
    assert _run(XSSDetector(), site) == []


def test_raw_multiline_echo_is_really_xss():
    """S3 不转义，尖括号原样输出——这是真实的 XSS 风险，必须报。"""
    site = SemanticSite({"q": "echo"}, echo_style="multiline")
    assert _types(_run(XSSDetector(), site)) == {VulnType.XSS}
