"""语义站点模型：按"服务端真的会怎么处理这个参数"给出响应（健康项 1.3/1.4/4.4）。

## 为什么需要它

`tests/` 里曾有一批"最小站点模型"，实现方式是 `if "'1'='2" in q: 返回空结果`——
按检测器发出的**载荷原文**分支。这样的桩有个致命后果：检测器命中只说明
"它找到了自己刚发出去的字符串"，与"服务端存在该漏洞"没有任何关系。项目自己在
`webvuln/lab/target.py` 里已经把这个模式写成了反面教材，但测试层一直没跟上。

本模块把那批桩换成**按语义求值**的站点：

| 参数处理器 | 真实语义 | 判定依据因此来自 |
|---|---|---|
| `sql` | 取值真的拼进 SQLite 的 LIKE 查询 | SQL 语法与结果集 |
| `echo` | 原样输出（不转义） | 是否做了转义这一事实 |
| `path` | `posixpath.normpath` 拼接后是否逃出根 | 路径归一化 |
| `object_ref` | 按主键取记录、不校验归属 | 记录是否存在 |
| `ssrf` | 真的按 URL 抓取，内网地址返回内部文档 | URL 主机分类 |
| `xml` | 真的过 expat 解析并解析外部实体 | XML 实体求值 |
| `shell` | 按 `;`/`&&`/`\\|` 切分并解释命令行 | shell 语义 |
| `template` | `{{ }}`/`${ }`/`<%= %>` 真的算术求值 | 表达式求值结果 |
| `jwt_none` | 真的解 base64 头部，`alg=none` 就放行 | JWT 结构 |
| `redirect` | 取值是绝对 URL 就真跳 | URL 解析 |
| `deserialize` | 真的做反序列化（受限 Unpickler） | 序列化格式合法性 |

所以"检测器命中"现在意味着"这个载荷在真语义下确实成立"，而不是"桩为它
定制了返回值"。任何语义等价的载荷（`1=1` 与 `'a'='a'`、`{{7*7}}` 与 `{{2+3}}`）
都会得到同样的结果——这正是循环论证桩做不到的。

## 边界

- 不碰网络：`SemanticSite` 是进程内的 `Transport` 实现，不开 socket；
- 不读本机文件：外部实体只解析到靶场内置的口令样本，`deserialize` 用
  白名单 `Unpickler`，任何 gadget 一律拒绝；
- 不随机：同一请求永远同一响应（需要"动态页面"的用例另用带 seed 的桩）。
"""
from __future__ import annotations

import ast
import base64
import binascii
import html
import io
import json
import operator
import pickle
import re
import shlex
import xml.parsers.expat
from dataclasses import dataclass, field
from typing import Callable, Optional
from urllib.parse import parse_qs, quote, urlparse

from webvuln.contracts.transport import Transport
from webvuln.models.schemas import HttpSpec, ResponseSnapshot

# 与 `lab/target.py` 共用同一套数据与判据，避免"两个靶场两套事实"
from webvuln.lab.target import (
    DOCS_SIDEBAR, FAKE_PASSWD, SITE_FOOTER, _read_page, _render_results,
    _search_rows, _user_block,
)

# 内网 / 云元数据地址：SSRF 处理器的"抓取目标分类"依据
_METADATA_HOSTS = frozenset({"169.254.169.254", "metadata.google.internal"})
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost"})

# shell 处理器认识哪些命令（只读命令，且不真的执行任何进程）
_SHELL_COMMANDS: dict[str, str] = {
    "id": "uid=33(www-data) gid=33(www-data) groups=33(www-data)",
    "whoami": "www-data",
    "pwd": "/var/www/html",
    "uname": "Linux webvuln-lab 6.8.0 #1 SMP x86_64 GNU/Linux",
}

# 模板语法：Jinja/Twig、JSP-EL、ERB 三种常见形态
_TEMPLATE_PATTERNS = (
    re.compile(r"\{\{\s*(?P<expr>[^{}]+?)\s*\}\}"),
    re.compile(r"\$\{\s*(?P<expr>[^{}]+?)\s*\}"),
    re.compile(r"<%=\s*(?P<expr>[^%]+?)\s*%>"),
)

# 模板表达式只允许整数算术：够验证"是否被求值"，不足以执行任何东西
_ARITHMETIC_OPS = {
    ast.Add: operator.add, ast.Sub: operator.sub,
    ast.Mult: operator.mul, ast.Div: operator.floordiv,
    ast.Mod: operator.mod, ast.Pow: operator.pow,
}


@dataclass
class Handled:
    """一个参数处理器对响应的影响。"""

    status: int = 200
    body: str = ""
    headers: dict[str, str] = field(default_factory=dict)


# --------------------------------------------------------------- 处理器
def _handle_sql(value: str, site: "SemanticSite") -> Optional[Handled]:
    """取值拼进 SQL：判据来自 SQL 语义（语法错误 / 结果集）。

    结果页直接复用 `lab/target.py` 的渲染函数——同一份商品数据、同一套版面。
    这一条很关键：布尔型判定看的是"恒真 vs 恒假响应长度的相对差"，
    如果这里把结果页简化掉（少渲染摘要），常量版面会把差异稀释到阈值以下，
    于是真站点上能确认的注入在模型里变成"差异不足"。模型必须够真，
    否则测出来的只是模型的简化程度。
    """
    rows, error = _search_rows(value)
    if error:
        return Handled(500, f"<pre>sqlite3.OperationalError: {error}</pre>")
    return Handled(200, _render_results(rows))


def _handle_echo(value: str, site: "SemanticSite") -> Optional[Handled]:
    """把取值输出到页面上；输出形态由站点属性决定，不是对载荷的识别。

    S1/S2/S3 三种形态（HTML 转义 / URL 编码 / 保留原文但加换行缩进）在
    v1.1.0 是误报根因所在，这里用站点属性表达，测试因此不必再"看载荷分支"。
    """
    style = site.echo_style
    if style == "escape":
        rendered = html.escape(value)
        body = f"<p class='result'>keyword: {rendered}</p>"
    elif style == "urlencode":
        rendered = quote(value, safe="")
        body = f"<p class='result'>keyword: {rendered}</p>"
    elif style == "multiline":
        body = f"<pre>\n    {value}\n</pre>"
    else:
        body = f"<p class='result'>keyword: {value}</p>"
    return Handled(200, body)


def _handle_path(value: str, site: "SemanticSite") -> Optional[Handled]:
    """把取值当相对路径拼接；逃出根目录就读到系统文件。

    页面上的文件内容与文件名都按 HTML 转义输出：路径穿越是"读到了根目录外的
    文件"，与"参数是否被原样反射"是两件事。把这两件事混在一起，就会让一个
    只有 LFI 的站点在 XSS 检测器那里也"命中"——那是站点模型的错，不是真漏洞。
    """
    content, escaped = _read_page(value)
    if escaped:
        return Handled(200, f"<pre class='file'>{html.escape(content)}</pre>")
    return Handled(200, f"<p class='file'>page rendered（{html.escape(value[:40])}）</p>")


def _handle_object_ref(value: str, site: "SemanticSite") -> Optional[Handled]:
    """按主键取记录，不校验归属（越权洞本身）。"""
    return Handled(200, _user_block(value))


def _handle_ssrf(value: str, site: "SemanticSite") -> Optional[Handled]:
    """真的按 URL 抓取：内网地址返回内部文档，外部地址返回普通页面。"""
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https"):
        return None              # 不是 URL：服务端不会去抓，参数惰性
    host = (parsed.hostname or "").lower()
    if host in _METADATA_HOSTS:
        return Handled(200, "<pre>instance-id: i-0abc123\nami-0def456\naws_access_key: AKIAEXAMPLE</pre>")
    if host in _LOOPBACK_HOSTS:
        return Handled(200, f"<pre>root:x:0:0:root:/root:/bin/bash\n{parsed.path}</pre>")
    return Handled(200, f"<p>fetched: {parsed.netloc}{parsed.path}</p>")


def _handle_xml(value: str, site: "SemanticSite") -> Optional[Handled]:
    """真的过 expat 解析，并由我们决定外部实体指向哪份内容。

    实体解析交给真实 XML 解析器（`ExternalEntityRefHandler`），不是"看载荷里
    有没有 `<!ENTITY`"；解析器只会拿到靶场内置的口令样本，绝不读本机文件。
    """
    if not value.lstrip().startswith("<"):
        return None              # 不是 XML：服务端不会按 XML 解析
    chunks: list[str] = []
    parser = xml.parsers.expat.ParserCreate()
    parser.CharacterDataHandler = chunks.append

    def _resolve_entity(context, base, system_id, public_id):  # noqa: ANN001
        sub = parser.ExternalEntityParserCreate(context)
        sub.Parse(FAKE_PASSWD.encode("utf-8"), True)
        return 1

    parser.ExternalEntityRefHandler = _resolve_entity
    try:
        parser.Parse(value.encode("utf-8"), True)
    except xml.parsers.expat.ExpatError as exc:
        return Handled(400, f"<pre>XML parse error: {exc}</pre>")
    return Handled(200, f"<pre>{''.join(chunks)}</pre>")


def _handle_shell(value: str, site: "SemanticSite") -> Optional[Handled]:
    """按 shell 语义切分命令并"执行"只读命令。

    切分依据是真正的分隔符（`;`、`&&`、`||`、`|`）与词元，不是载荷原文匹配；
    执行阶段只查只读命令表，不启动任何进程。
    """
    if not re.search(r"[;|&]", value):
        return None              # 没有命令分隔符：不会形成第二条命令
    segments = re.split(r"\s*(?:\|\||&&|;|\|)\s*", value)
    outputs = []
    for segment in segments:
        try:
            argv = shlex.split(segment)
        except ValueError:
            continue
        if not argv:
            continue
        output = _SHELL_COMMANDS.get(argv[0])
        if output:
            outputs.append(output)
    if not outputs:
        return Handled(200, "<pre>command not found: 只读命令表里没有它</pre>")
    joined = "\n".join(outputs)
    return Handled(200, f"<pre>{joined}</pre>")


def _eval_arithmetic(expression: str) -> Optional[int]:
    """只算整数算术表达式；含任何调用/名字/属性访问都返回 None。"""
    try:
        tree = ast.parse(expression, mode="eval")
    except SyntaxError:
        return None

    def _eval(node):
        if isinstance(node, ast.Expression):
            return _eval(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, int):
            return node.value
        if isinstance(node, ast.BinOp) and type(node.op) in _ARITHMETIC_OPS:
            return _ARITHMETIC_OPS[type(node.op)](_eval(node.left), _eval(node.right))
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            return -_eval(node.operand)
        raise ValueError("不支持的表达式")

    try:
        return _eval(tree)
    except (ValueError, ZeroDivisionError, TypeError):
        return None


def _handle_template(value: str, site: "SemanticSite") -> Optional[Handled]:
    """真的做模板求值：表达式算出来的结果替换掉表达式本身。"""
    rendered = value
    changed = False
    for pattern in _TEMPLATE_PATTERNS:
        def _substitute(match: re.Match[str]) -> str:
            nonlocal changed
            result = _eval_arithmetic(match.group("expr"))
            if result is None:
                return match.group(0)
            changed = True
            return str(result)
        rendered = pattern.sub(_substitute, rendered)
    if not changed:
        return None              # 没有可求值的表达式：不构成模板注入证据
    return Handled(200, f"<p class='rendered'>hello {rendered}</p>")


def _decode_jwt_part(part: str) -> Optional[dict]:
    """解出 JWT 某一段的 JSON 声明；两种真实实现都接受。

    1. 标准实现：base64url 解码后取 JSON；
    2. 手写实现：`header, payload, sig = token.split(".")` 后直接
       `json.loads(payload)`，完全不 base64 解码——这是真实漏洞代码里常见的写法，
       也正是"服务端信任客户端提交的声明"这一问题的朴素形态。
    两种都不是"按载荷原文分支"：解出来的是结构，判定的是 `alg` 字段的值。
    """
    padded = part + "=" * (-len(part) % 4)
    raw = ""
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        raw = part.strip()
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return None
    return data if isinstance(data, dict) else None


def _handle_jwt_none(value: str, site: "SemanticSite") -> Optional[Handled]:
    """真的校验 JWT：`alg=none` 被接受才算漏洞。

    只回显令牌本身不算（那是 `is_merely_reflected` 负责挡的误报）：
    这里回应的是**服务端解出来的声明**，与令牌原文无关。
    """
    parts = value.split(".")
    if len(parts) != 3:
        return None
    header = _decode_jwt_part(parts[0])
    claims = _decode_jwt_part(parts[1])
    if header is None or claims is None:
        return None
    if str(header.get("alg", "")).lower() != "none":
        return Handled(401, "<pre>invalid signature</pre>")
    return Handled(200, f"<pre>{json.dumps(claims, ensure_ascii=False)}</pre>")


def _handle_redirect(value: str, site: "SemanticSite") -> Optional[Handled]:
    """取值是绝对 URL 且不是本站 → 真的跳过去（开放重定向）。"""
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None
    if parsed.netloc.lower() == urlparse(site.base_url).netloc.lower():
        return None              # 跳到自己的域名不是开放重定向
    return Handled(302, "", {"Location": value})


class _RestrictedUnpickler(pickle.Unpickler):
    """只允许基础类型的反序列化器：任何 `GLOBAL`/`REDUCE` gadget 一律拒绝。"""

    SAFE_BUILTINS = frozenset({"dict", "list", "tuple", "set", "int", "str", "bytes"})

    def find_class(self, module, name):  # noqa: ANN001
        if module == "builtins" and name in self.SAFE_BUILTINS:
            return super().find_class(module, name)
        raise pickle.UnpicklingError(f"拒绝反序列化全局对象 {module}.{name}")


def _handle_deserialize(value: str, site: "SemanticSite") -> Optional[Handled]:
    """真的反序列化：只有合法序列化格式才会被解析，解析后按对象内容回显。

    这一条特意做成"真解析"：检测器现在发的是标记串（`wvxss7k__reduce__`），
    真解析器会直接报格式错误——也就是说**这类标记载荷在真实端点上不可能
    被确认**。这个事实由 `tests/test_detector_judgment.py` 里标注的已知限制记录，
    而不是靠桩返回"管理员会话"来掩盖。
    """
    candidates = [value]
    try:
        candidates.append(base64.b64decode(value, validate=True).decode("latin-1"))
    except (binascii.Error, ValueError):
        pass

    for raw in candidates:
        stream = raw.encode("latin-1", errors="replace")
        try:
            obj = _RestrictedUnpickler(io.BytesIO(stream)).load()
        except Exception:        # 反序列化失败：真实服务端通常回 400/500
            continue
        role = ""
        if isinstance(obj, dict):
            role = str(obj.get("role") or "")
        if role.lower() in ("admin", "administrator"):
            return Handled(200, "<pre>administrator session granted</pre>")
        return Handled(200, f"<pre>deserialized: {obj!r}</pre>")
    return Handled(400, "<pre>deserialization failed: unsupported payload</pre>")


Handler = Callable[[str, "SemanticSite"], Optional[Handled]]

HANDLERS: dict[str, Handler] = {
    "sql": _handle_sql,
    "echo": _handle_echo,
    "path": _handle_path,
    "object_ref": _handle_object_ref,
    "ssrf": _handle_ssrf,
    "xml": _handle_xml,
    "shell": _handle_shell,
    "template": _handle_template,
    "jwt_none": _handle_jwt_none,
    "redirect": _handle_redirect,
    "deserialize": _handle_deserialize,
}

_PORTAL_TITLE = "门店查询"


class SemanticSite(Transport):
    """按参数语义回应请求的进程内站点。

    `params` 声明"这个参数在服务端真的做什么"：
    `SemanticSite({"q": "sql", "page": "path", "id": "object_ref"})`。
    一个参数可以有多个处理器（`{"q": ("sql", "echo")}`），对应真实应用里
    "先查库、再把关键词回显到页面上"这种同一参数的多种用法。
    未声明的参数一律惰性（不参与任何输出）——负样本靠这一点成立。
    """

    ECHO_STYLES = ("raw", "escape", "urlencode", "multiline")

    def __init__(
        self,
        params: dict[str, str] | None = None,
        *,
        files: dict[str, tuple[int, str]] | None = None,
        echo_style: str = "raw",
        cors: str = "none",
        soft_404: str | None = None,
        fixed_redirect: str | None = None,
        extra_html: str = "",
        dynamic_noise: bool = False,
        base_url: str = "http://t.example.com",
    ) -> None:
        declared: dict[str, tuple[str, ...]] = {}
        for name, handlers in (params or {}).items():
            chain = (handlers,) if isinstance(handlers, str) else tuple(handlers)
            unknown = set(chain) - set(HANDLERS)
            if unknown:
                raise ValueError(f"未知的参数处理器: {sorted(unknown)}")
            declared[name] = chain
        if cors not in ("none", "reflect", "whitelist"):
            raise ValueError(f"未知的 CORS 模式: {cors}")
        if echo_style not in self.ECHO_STYLES:
            raise ValueError(f"未知的回显形态: {echo_style}")
        self.params = declared
        self.files = dict(files or {})
        self.echo_style = echo_style
        self.cors = cors
        # 软 404：所有路径都回 200 + 统一错误页（真实站点的常见做法，
        # 用来验证"200 不等于泄露"）
        self.soft_404 = soft_404
        # 站点对任何请求都 302 到固定的相对路径（安全形态：不跟随外部输入）
        self.fixed_redirect = fixed_redirect
        # 页面固定附加内容（如价签上的 49.00），用于"页面自带数字不等于模板求值"
        self.extra_html = extra_html
        # 动态页面：每次响应的长度都不同（真实站点的时间戳 / CSRF token）。
        # 用请求序号生成确定性噪声，既复现"页面自己在变"，又保证测试可重复。
        self.dynamic_noise = dynamic_noise
        self.base_url = base_url
        self.requests: list[HttpSpec] = []      # 与 FakeTransport 同名，便于断言"零发包"

    # -------------------------------------------------------------- 响应拼装
    def _page(self, title: str, inner: str) -> str:
        return (
            "<!doctype html><html lang='zh'><meta charset='utf-8'>"
            f"<title>{title}</title><body><h1>{title}</h1>{inner}"
            f"{DOCS_SIDEBAR}<footer>{SITE_FOOTER}</footer></body></html>"
        )

    def _headers_for(self, spec: HttpSpec) -> dict[str, str]:
        origin = spec.headers.get("Origin", "")
        if self.cors == "reflect" and origin:
            return {
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Credentials": "true",
            }
        if self.cors == "whitelist":
            return {"Access-Control-Allow-Origin": "https://shop.example.com"}
        return {}

    def _respond(self, spec: HttpSpec) -> tuple[int, str, dict[str, str]]:
        parsed = urlparse(spec.url)
        path = parsed.path or "/"

        if path in self.files:
            status, body = self.files[path]
            return status, body, self._headers_for(spec)
        if path not in ("", "/"):
            if self.soft_404 is not None:
                return 200, self.soft_404, self._headers_for(spec)
            return 404, "not found", self._headers_for(spec)
        if self.fixed_redirect is not None:
            return 302, "", {"Location": self.fixed_redirect}

        # 查询串里的参数同样参与语义（发现层给出的端点会带 -- 传参）
        values = dict(spec.params)
        for key, items in parse_qs(parsed.query).items():
            values.setdefault(key, items[0])

        fragments: list[str] = []
        status = 200
        headers = self._headers_for(spec)
        for name, value in values.items():
            for handler_name in self.params.get(name, ()):
                result = HANDLERS[handler_name](value, self)
                if result is None:
                    continue
                fragments.append(result.body)
                headers = {**headers, **result.headers}
                if result.status != 200:
                    # 300（开放重定向）与 4xx/5xx 都是"这个参数改变了响应",
                    # 必须原样带出去，否则重定向的 302 会被页面包装成 200。
                    status = result.status
        if not fragments:
            fragments.append(f"<p>欢迎光临。当前查询：{html.escape(str(values.get('q', '')))}</p>")
        if self.extra_html:
            fragments.append(self.extra_html)
        return status, self._page(_PORTAL_TITLE, "".join(fragments)), headers

    # ------------------------------------------------------------ Transport
    def send(self, spec: HttpSpec) -> ResponseSnapshot:
        self.requests.append(spec)
        status, body, headers = self._respond(spec)
        if self.dynamic_noise:
            noise = 800 + (len(self.requests) * 37) % 400
            body = body + "<!--" + "y" * noise + "-->"
        return ResponseSnapshot(status_code=status, headers=headers, body=body,
                                elapsed_ms=1)

    def send_pinned(self, spec: HttpSpec, resolved_ip: str) -> ResponseSnapshot:
        return self.send(spec)

    def send_attack(self, spec: HttpSpec, identity: str = "a") -> ResponseSnapshot:
        """攻击类发送：真实出口层会打 context=attack 标记并记攻击预算。

        站点本身只负责"服务端怎么回应"，打标记是出口层的职责；这里保持
        与 `EgressGateway` 同名同签名，才能让"检测器与攻击函数跑同一个站点"
        这类一致性测试直接传站点当 gateway。
        """
        return self.send(spec.model_copy(update={"context": "attack"}))
