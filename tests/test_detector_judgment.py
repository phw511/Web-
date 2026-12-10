"""检测器判定逻辑自测（章节03第 11--12 页：判定办法也要能抓住已知错误）。

与 test_state_machine 的端到端测试分工：这里只回答"给定已知响应，
检测器判定对不对"；端到端测试回答"真实调用链下输出什么"。
两类检查互相不可替代，共同底线是不修改样例标准来凑通过。

v1.1.1（D2）起覆盖**全部 13 类**检测器，每类两个方向：
- 已知漏洞必须命中（漏报是能力问题）；
- 已知安全不得误报（误报是可信度问题，比漏报更伤）。
另有 S1–S3 三个"安全站点"形态（HTML 转义回显 / URL 编码回显 / 带换行缩进
回显）：这类站点会把载荷原样吐出来，v1.1.0 正是把它们判成了 XXE 与 JWT。
"""
import html
from urllib.parse import quote

import pytest

from webvuln.detector.auth_config import CORSDetector, JWTDetector, RedirectDetector
from webvuln.detector.config import ConfigExposureDetector
from webvuln.detector.idor import IDORDetector
from webvuln.detector.lfi import LFIDetector
from webvuln.detector.server_side import CmdIDetector, SSRFDetector, XXEDetector
from webvuln.detector.sqli import SQLiDetector
from webvuln.detector.template_deser import DeserDetector, SSTIDetector
from webvuln.detector.xss import XSSDetector
from webvuln.models.schemas import (
    HttpSpec, ResponseSnapshot, TargetRegistration, VulnType, now_iso,
)

SQLI_ERROR_BODY = "You have an error in your SQL syntax; check the manual"
NORMAL_BODY = "Welcome. Items: book, pen, cup, desk."


def _target() -> TargetRegistration:
    return TargetRegistration(id="t1", url="http://t.example.com",
                              submitted_by="sub1", submitted_at=now_iso())


def _base() -> HttpSpec:
    return HttpSpec(url="http://t.example.com", params={"q": "book"})


class _Gateway:
    """按规则返回 canned 响应的桩网关：只服务判定自测，不触网。"""

    def __init__(self, fn):
        self.fn = fn

    def send(self, spec) -> ResponseSnapshot:
        return self.fn(spec)


# ---- SQLi：已知漏洞必须命中，已知安全必须不命中 ----

def test_sqli_known_vulnerable_hit():
    def fn(spec):
        q = spec.params.get("q", "")
        if q.endswith("'"):
            return ResponseSnapshot(status_code=500, body=SQLI_ERROR_BODY)
        if "'1'='2" in q:
            return ResponseSnapshot(status_code=200, body="Empty.")
        return ResponseSnapshot(status_code=200, body=NORMAL_BODY)

    cands = SQLiDetector().detect(_Gateway(fn), _target(), _base(), "s1")
    assert len(cands) == 1
    assert cands[0].vuln_type == VulnType.SQLI
    assert "错误型信号" in cands[0].claim      # 判定依据写进 claim，可核查


def test_sqli_known_safe_no_false_positive():
    def fn(spec):
        return ResponseSnapshot(status_code=200, body=NORMAL_BODY)

    assert SQLiDetector().detect(_Gateway(fn), _target(), _base(), "s1") == []


def test_sqli_error_only_without_boolean_still_hit():
    # 仅错误型信号、无长度差也应命中（已知错误的另一形态）
    def fn(spec):
        q = spec.params.get("q", "")
        if q.endswith("'"):
            return ResponseSnapshot(status_code=500, body=SQLI_ERROR_BODY)
        return ResponseSnapshot(status_code=200, body=NORMAL_BODY)

    cands = SQLiDetector().detect(_Gateway(fn), _target(), _base(), "s1")
    assert len(cands) == 1 and "错误型信号" in cands[0].claim


# ---- XSS：未转义反射命中，转义形态不报 ----

def test_xss_unescaped_reflection_hit():
    def fn(spec):
        return ResponseSnapshot(status_code=200,
                                body=f"Echo: {spec.params['q']} rendered.")

    cands = XSSDetector().detect(_Gateway(fn), _target(), _base(), "s1")
    assert len(cands) == 1 and cands[0].vuln_type == VulnType.XSS


def test_xss_escaped_reflection_no_hit():
    # 已知安全输出：金丝雀被转义为 &lt; &gt;，不得报候选
    def fn(spec):
        return ResponseSnapshot(status_code=200, body="Echo: wvxss7k&lt;svg&gt;")

    assert XSSDetector().detect(_Gateway(fn), _target(), _base(), "s1") == []


# ---- LFI：路径穿越读到口令特征命中，正常响应不报 ----

def test_lfi_known_vulnerable_hit():
    def fn(spec):
        if "etc/passwd" in spec.params.get("q", ""):
            return ResponseSnapshot(
                status_code=200,
                body="root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin")
        return ResponseSnapshot(status_code=200, body=NORMAL_BODY)

    cands = LFIDetector().detect(_Gateway(fn), _target(), _base(), "s1")
    assert len(cands) == 1 and cands[0].vuln_type == VulnType.LFI


def test_lfi_known_safe_no_hit():
    def fn(spec):
        return ResponseSnapshot(status_code=200, body=NORMAL_BODY)

    assert LFIDetector().detect(_Gateway(fn), _target(), _base(), "s1") == []


# =====================================================================
# v1.1.1（D2）：13 类检测器的"必中 / 不误报"矩阵
#
# 每个用例都是一个最小站点模型：只对"该类型真的成立"的请求返回特征，
# 其余一律返回普通页面。这样断言不会被其它参数或页面噪声掩盖。
# =====================================================================

PORTAL = "<html><body><h1>门店查询</h1><p>欢迎光临</p></body></html>"


def _run(detector, respond, *, params=None, target=None):
    return detector.detect(_Gateway(respond), target or _target(),
                           HttpSpec(url="http://t.example.com",
                                    params=dict(params or {"q": "book"})),
                           "s1")


def _types(cands):
    return {c.vuln_type for c in cands}


# ---- 4. IDOR：相邻对象响应不同（疑似），参数无关则不报 ----

def test_idor_known_vulnerable_hit_as_suspected():
    def fn(spec):
        ident = spec.params.get("id", "")
        if ident == "2":
            return ResponseSnapshot(status_code=200, body="Bob 的账单：5 条记录，" + "x" * 400)
        return ResponseSnapshot(status_code=200, body="Alice 的账单：1 条记录")

    cands = _run(IDORDetector(), fn, params={"id": "1"})
    assert len(cands) == 1
    # D3：单身份只能给"疑似"，claim 必须写明，不能暗示已确认
    assert "仅构成疑似" in cands[0].claim


def test_idor_public_directory_no_hit():
    """参数不影响内容的公开目录不是越权——换 id 内容一样就不能报。"""
    def fn(spec):
        return ResponseSnapshot(status_code=200, body=PORTAL)

    assert _run(IDORDetector(), fn, params={"id": "1"}) == []


# ---- 5. 敏感文件暴露：只有该文件特有的内容才算 ----

def test_config_known_vulnerable_hit():
    def fn(spec):
        if spec.url.endswith("/.git/HEAD"):
            return ResponseSnapshot(status_code=200, body="ref: refs/heads/main\n")
        return ResponseSnapshot(status_code=404, body="not found")

    cands = _run(ConfigExposureDetector(), fn, params={})
    assert cands and all(c.vuln_type == VulnType.CONFIG for c in cands)


def test_config_safe_site_returns_200_pages_but_no_signature():
    """所有路径都返回 200 的自定义错误页：含 class="x"，但不是泄露。"""
    def fn(spec):
        return ResponseSnapshot(
            status_code=200,
            body='<html><body class="error"><a href="/home">返回首页</a></body></html>')

    assert _run(ConfigExposureDetector(), fn, params={}) == []


# ---- 6. SSRF ----

def test_ssrf_known_vulnerable_hit():
    def fn(spec):
        if "169.254.169.254" in spec.params.get("q", ""):
            return ResponseSnapshot(status_code=200, body="instance-id: i-0abc\nami-123")
        return ResponseSnapshot(status_code=200, body=PORTAL)

    assert _types(_run(SSRFDetector(), fn)) == {VulnType.SSRF}


def test_ssrf_safe_site_no_hit():
    assert _run(SSRFDetector(), lambda spec: ResponseSnapshot(
        status_code=200, body=PORTAL)) == []


# ---- 7. 命令注入 ----

def test_cmdi_known_vulnerable_hit():
    def fn(spec):
        q = spec.params.get("q", "")
        if "; id" in q or "| id" in q or "&& id" in q:
            return ResponseSnapshot(status_code=200,
                                    body="uid=33(www-data) gid=33(www-data) groups=33")
        return ResponseSnapshot(status_code=200, body=PORTAL)

    assert _types(_run(CmdIDetector(), fn)) == {VulnType.CMDI}


def test_cmdi_safe_site_echoing_payload_no_hit():
    """回显站点把 `; id` 原样打印：`groups=` 不在页面上，不能报。"""
    def fn(spec):
        return ResponseSnapshot(status_code=200,
                                body=f"<p>搜索：{spec.params.get('q', '')}</p>")

    assert _run(CmdIDetector(), fn) == []


# ---- 8. XXE ----

XXE_BODY = "root:x:0:0:root:/root:/bin/bash"


def test_xxe_known_vulnerable_hit():
    def fn(spec):
        if "<!ENTITY" in spec.params.get("q", ""):
            return ResponseSnapshot(status_code=200, body=XXE_BODY)
        return ResponseSnapshot(status_code=200, body=PORTAL)

    assert _types(_run(XXEDetector(), fn)) == {VulnType.XXE}


def test_xxe_safe_site_no_hit():
    assert _run(XXEDetector(), lambda spec: ResponseSnapshot(
        status_code=200, body=PORTAL)) == []


# ---- 9. CORS ----

def test_cors_known_vulnerable_hit():
    def fn(spec):
        origin = spec.headers.get("Origin", "")
        if origin:
            return ResponseSnapshot(status_code=200, headers={
                "Access-Control-Allow-Origin": origin,
            }, body=PORTAL)
        return ResponseSnapshot(status_code=200, body=PORTAL)

    assert _types(_run(CORSDetector(), fn)) == {VulnType.CORS}


def test_cors_whitelist_no_hit():
    def fn(spec):
        return ResponseSnapshot(status_code=200, headers={
            "Access-Control-Allow-Origin": "https://shop.example.com",
        }, body=PORTAL)

    assert _run(CORSDetector(), fn) == []


# ---- 10. JWT ----

JWT_BODY = '{"user":"attacker","role":"admin","scope":"all"}'


def test_jwt_known_vulnerable_hit():
    def fn(spec):
        if spec.params.get("q", "").startswith('{"alg":'):
            return ResponseSnapshot(status_code=200, body=JWT_BODY)
        return ResponseSnapshot(status_code=200, body='{"user":"guest"}')

    assert _types(_run(JWTDetector(), fn)) == {VulnType.JWT}


def test_jwt_safe_site_echoing_token_no_hit():
    """站点把提交的令牌原样（还带转义）打印出来 ≠ 接受了 alg=none。"""
    def fn(spec):
        return ResponseSnapshot(
            status_code=200,
            body=f"<pre>token: {html.escape(spec.params.get('q', ''))}</pre>")

    assert _run(JWTDetector(), fn) == []


# ---- 11. 开放重定向 ----

def test_redirect_known_vulnerable_hit():
    def fn(spec):
        if "evil.example" in spec.params.get("q", ""):
            return ResponseSnapshot(status_code=302, headers={
                "Location": "https://evil.example/phish"}, body="")
        return ResponseSnapshot(status_code=200, body=PORTAL)

    assert _types(_run(RedirectDetector(), fn)) == {VulnType.REDIRECT}


def test_redirect_relative_location_no_hit():
    def fn(spec):
        return ResponseSnapshot(status_code=302, headers={"Location": "/login"}, body="")

    assert _run(RedirectDetector(), fn) == []


# ---- 12. SSTI ----

def test_ssti_known_vulnerable_hit():
    def fn(spec):
        q = spec.params.get("q", "")
        if "{{" in q:
            return ResponseSnapshot(status_code=200, body="<p>hello wvxss7k49</p>")
        return ResponseSnapshot(status_code=200, body=PORTAL)

    assert _types(_run(SSTIDetector(), fn)) == {VulnType.SSTI}


def test_ssti_page_with_number_49_only_no_hit():
    """页面本身出现 49（价格/编号）不能被当成模板求值。"""
    def fn(spec):
        return ResponseSnapshot(status_code=200, body="<p>¥49.00</p>" + PORTAL)

    assert _run(SSTIDetector(), fn) == []


# ---- 13. 反序列化 ----

def test_deser_known_vulnerable_hit():
    def fn(spec):
        if "__reduce__" in spec.params.get("q", ""):
            return ResponseSnapshot(status_code=200,
                                    body="wvxss7k administrator session granted")
        return ResponseSnapshot(status_code=200, body=PORTAL)

    assert _types(_run(DeserDetector(), fn)) == {VulnType.DESER}


def test_deser_safe_page_mentioning_resource_no_hit():
    """`resource`/`source` 里都有 rce 子串：这类词不能当反序列化证据。"""
    def fn(spec):
        return ResponseSnapshot(
            status_code=200,
            body="<p>静态资源 resource 加载失败，请检查 source 配置</p>" + PORTAL)

    assert _run(DeserDetector(), fn) == []


# =====================================================================
# S1–S3：安全站点的三种"回显形态"
#
# v1.1.0 的误报就出在这里：载荷自带的特征词（file:///etc/passwd、admin、
# 7*7）出现在回显里，判定却把它当成"服务端解析了载荷"。
# =====================================================================

SAFE_SITE_MODES = {
    # S1：标准 HTML 转义
    "S1_escape": lambda value: f"<p>{html.escape(value)}</p>",
    # S2：URL 编码后再回显
    "S2_urlencode": lambda value: f"<p>{quote(value, safe='')}</p>",
    # S3：保留结构但加换行与缩进
    "S3_multiline": lambda value: "<pre>\n    " + value + "\n</pre>",
}

SERVER_AND_TEMPLATE_DETECTORS = [
    SSRFDetector(), CmdIDetector(), XXEDetector(), JWTDetector(),
    SSTIDetector(), DeserDetector(),
]


@pytest.mark.parametrize("mode", sorted(SAFE_SITE_MODES))
@pytest.mark.parametrize("detector", SERVER_AND_TEMPLATE_DETECTORS,
                         ids=[d.name for d in SERVER_AND_TEMPLATE_DETECTORS])
def test_safe_sites_echoing_input_never_report(detector, mode):
    render = SAFE_SITE_MODES[mode]

    def fn(spec):
        value = next(iter(spec.params.values()), "")
        return ResponseSnapshot(status_code=200, body=render(value))

    found = _run(detector, fn)
    assert found == [], (
        f"{detector.name} 在 {mode} 回显站点上误报："
        f"{[c.claim for c in found]}")


@pytest.mark.parametrize("mode", sorted(SAFE_SITE_MODES))
def test_safe_sites_do_not_fire_xss(mode):
    """转义回显不是 XSS（S1/S2 都必须不报；S3 原样回显 svg 属于真实风险）。"""
    if mode == "S3_multiline":
        pytest.skip("S3 不转义，尖括号原样输出，属于真实 XSS 风险")
    render = SAFE_SITE_MODES[mode]

    def fn(spec):
        return ResponseSnapshot(status_code=200,
                                body=render(spec.params.get("q", "")))

    assert _run(XSSDetector(), fn) == []
