"""离线靶场：一个"真的执行 SQL、真的渲染模板、真的拼路径"的模拟应用。

## 为什么重写（v1.0.2）

v1.0.1 的靶场每个分支都是 `if "1'='1" in q` 这样的**字面量匹配**，等价于
"检测器发了什么字符串就返回什么"。于是 `TP=5 / FP=0` 只证明了"检测器能打中
为它定制的靶子"，不能外推到任何真实系统——这是循环论证，不是评测。

现在的实现把判定权交还给语言本身：

- 搜索走真的 SQLite 内存库，`q` 直接拼进 SQL 字符串。裸引号产生**真实的**
  语法错误；`' AND '1'='1' -- ` 与 `' AND 1=1 -- ` 这类语义等价的载荷得到
  **相同**的结果集。判据来自 SQL 语义，不来自"检测器发了什么"。
- 页面用真的字符串模板拼接，`q` 不转义（这是洞），`lang` 不参与输出（负样本）。
- `page` 走真的 `posixpath.normpath` 路径拼接，**逃出根目录**才返回口令文件
  样本。`foo/../bar` 归一化后仍在根内，因此不会被误判为穿越。
- `id` 走真的按主键取记录，不校验归属（这是洞）。

## 洞在哪（真值表由这段源码推出，见 `lab/truth.py`）

| 位置 | 洞 | 负样本对照 |
|---|---|---|
| `q` | 拼进 SQL（错误型 + 布尔型）、不转义回显（反射型 XSS） | — |
| `page` | 直接拼文件路径（LFI） | `lang` 不参与路径 |
| `id` | 按主键取记录且不校验归属（IDOR） | `doc` 不参与查询 |
| `/search?x` | `x` 原样回显（**子页面** XSS，用于验证 D1） | `/account` 做了归属校验 |
| — | — | `/.DS_Store` 等返回 404 |

身份：请求头 `X-Lab-User: alice|bob` 模拟两个用户。`/` 上的 `id` 不校验归属
（任意身份都能读任意账户，越权洞本身）；`/account` 校验归属（越权负样本）。
没有这个头时按匿名处理，`/account` 返回 401。

只监听 127.0.0.1，只读，不写文件、不执行命令、不发起外部请求。
口令文件内容是本模块内置的样本，不读本机任何真实文件。
"""
from __future__ import annotations

import posixpath
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

# 口令文件片段：LFI 命中的判据（内容由本模块内置，不读本机文件）
PASSWD_MARKER = "root:x:0:0:root:/root:/bin/bash\n"
FAKE_PASSWD = (
    PASSWD_MARKER
    + "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    + "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
)

# 站点虚拟根目录：`page` 参数相对它拼接，逃出这个前缀才算路径穿越
PAGE_ROOT = "/var/www/pages"

# 搜索 SQL 模板：参数**直接拼进字符串**，这就是注入点本身
SEARCH_SQL = "SELECT name, price, summary FROM products WHERE name LIKE '%{q}%'"

# 真实站点页脚里随处可见的技术栈字样。它的存在是为了让"按关键字判注入"的
# 检测器暴露误报——这些词本身不构成任何漏洞证据。
SITE_FOOTER = "Powered by MySQL 8.0 &middot; SQLite 3.42 &middot; nginx/1.24"

# 默认页侧栏：一页正常的技术说明，让"页面里出现 MySQL/SQLite"成为常态
DOCS_SIDEBAR = (
    "<aside><h2>部署说明</h2>"
    "<p>本服务使用 MySQL 8.0 存储业务数据，本地开发环境回落到 SQLite 3.42。"
    "迁移脚本位于 <code>migrations/</code>，执行前请先备份。</p>"
    "<p>检索若无结果，请确认索引已重建。</p></aside>"
)

# ---- 内存库：真表、真数据、真查询 ----
_LOCK = threading.Lock()
_DB = sqlite3.connect(":memory:", check_same_thread=False)
_DB.executescript("""
CREATE TABLE products(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  price REAL NOT NULL,
  summary TEXT NOT NULL
);
INSERT INTO products(name, price, summary) VALUES
 ('notebook',  12.5, 'A5 线圈本，80 页，纸质偏黄'),
 ('cookbook',  68.0, '精装菜谱，全彩印刷，含 120 道家常菜'),
 ('guidebook', 45.0, '城市徒步指南，附折叠地图'),
 ('sketchbook',32.0, '素描本，160g 米白纸，可平摊'),
 ('bookend',   89.0, '黄铜书立，一对装，防滑底座'),
 ('pen',        3.0, '中性笔 0.5mm，黑色'),
 ('cup',        8.0, '陶瓷马克杯 350ml'),
 ('desk',     240.0, '实木书桌 120x60cm');

CREATE TABLE users(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT NOT NULL,
  role TEXT NOT NULL,
  notes TEXT NOT NULL
);
INSERT INTO users(id, name, email, role, notes) VALUES
 (1, 'Alice', 'alice@example.com', 'viewer', ''),
 (2, 'Bob', 'bob@example.com', 'administrator',
  'Internal billing account. Quota 5000 USD/month, owner: finance-team. ' ||
  'Escalation path: #fin-oncall. Last audit 2026-09-30 by external firm. ' ||
  'Do not disable without CFO approval. Contact ext. 4417 for reconciliation. ' ||
  'Historical note: migrated from the legacy ledger in 2023, retained for audit. ' ||
  'Quarterly reconciliation is mandatory; the ledger snapshot lives in the ' ||
  'finance archive bucket and is immutable for seven years. Any adjustment ' ||
  'above 200 USD requires a second approver from the controller group.');
""")


def _page(title: str, inner: str) -> bytes:
    return (
        "<!doctype html><html lang='zh'><meta charset='utf-8'>"
        f"<title>{title}</title><body><h1>{title}</h1>{inner}"
        f"<footer>{SITE_FOOTER}</footer></body></html>"
    ).encode("utf-8")


def _search_rows(q: str):
    """执行拼接后的 SQL。返回 (rows, error)；出错时 error 非空。"""
    sql = SEARCH_SQL.format(q=q)
    try:
        with _LOCK:
            return _DB.execute(sql).fetchall(), ""
    except sqlite3.Error as exc:
        # 真实数据库的错误文本，含 "syntax error" / "unrecognized token" 等
        return None, f"{type(exc).__name__}: {exc}"


def _render_results(rows) -> str:
    if not rows:
        return (
            "<section class='empty'><p>没有找到匹配的商品。</p>"
            "<p>建议：换用更短的关键词，或检查拼写。</p></section>"
        )
    items = "".join(
        f"<li class='product'><h3>{name}</h3>"
        f"<p class='summary'>{summary}</p>"
        f"<p class='price'>¥{price:.2f}</p></li>"
        for name, price, summary in rows
    )
    return f"<ul class='results'>{items}</ul>"


def _read_page(name: str) -> tuple[str, bool]:
    """按 `page` 参数拼路径读取页面文件。

    返回 (内容, 是否逃出根目录)。逃出根目录就读到系统文件——这是 LFI 洞本身。
    """
    target = posixpath.normpath(posixpath.join(PAGE_ROOT, name))
    inside = target == PAGE_ROOT or target.startswith(PAGE_ROOT + "/")
    if not inside:
        return FAKE_PASSWD, True
    return f"<p>page: {posixpath.basename(target)}</p>", False


def _user_block(ident: str) -> str:
    """按主键取用户记录。不校验归属——任何 id 都能取到，这是 IDOR 洞本身。"""
    if not ident:
        return "<section class='user'>未指定账户</section>"
    try:
        with _LOCK:
            row = _DB.execute(
                "SELECT id, name, email, role, notes FROM users WHERE id=?", (ident,)
            ).fetchone()
    except sqlite3.Error:
        row = None
    if row is None:
        return "<section class='user'>account not found</section>"
    ident_, name, email, role, notes = row
    fields = (
        f"<div>id: {ident_}</div><div>name: {name}</div>"
        f"<div>email: {email}</div><div>role: {role}</div>"
    )
    if notes:
        fields += f"<div class='notes'>notes: {notes}</div>"
    return f"<section class='user'>{fields}</section>"


def _lab_identity(headers) -> str:
    """靶场的身份来源：请求头 `X-Lab-User: alice|bob`（离线演示用，非真实认证）。"""
    return str((headers or {}).get("X-Lab-User") or "").strip().lower()


def _account_response(params: dict[str, str], identity: str) -> tuple[int, bytes]:
    """负样本端点：**做了归属校验**的对象引用。

    与 `/` 上不校验归属的 `id` 构成对照：同一个探测器打到 `/account?id=2`，
    身份 alice 会拿到 403。用来证明"检测器不是见到 id 参数就报越权"（D3）。
    """
    if identity not in ("alice", "bob"):
        return 401, b"unauthorized: login required"
    ident = params.get("id", "")
    try:
        with _LOCK:
            row = _DB.execute(
                "SELECT id, name, email, role FROM users WHERE id=?", (ident,)
            ).fetchone()
    except sqlite3.Error:
        row = None
    if row is None:
        return 404, b"account not found"
    ident_, name, email, role = row
    if str(name).lower() != identity:
        return 403, b"forbidden: not your account"
    return 200, _page(
        "account",
        f"<section class='user'><div>id: {ident_}</div><div>name: {name}</div>"
        f"<div>email: {email}</div><div>role: {role}</div></section>",
    )


def _search_page(params: dict[str, str]) -> tuple[int, bytes]:
    """子页面：`x` 原样回显（真实 XSS 洞），其余参数一律不参与输出。

    存在的理由（D1）：验证攻击曾经固定发往目标注册时的根地址，于是"爬虫在
    子页面发现了真洞、验证却打到首页、结论变成证据不足"。这个页面让
    "子页面漏洞"在靶场里也能被端到端复现。
    """
    x = params.get("x", "")
    return 200, _page("search", f"<p class='result'>query: {x}</p>")


def _search_response(params: dict[str, str]) -> tuple[int, bytes]:
    """默认页：账户信息 + 搜索结果。

    参数语义（决定真值表）：
    - `q`    → 拼进 SQL，且不转义回显（SQLi + XSS）
    - `page` → 拼进文件路径（LFI）
    - `id`   → 按主键取记录（IDOR）
    - `lang` / `doc` → 完全不参与任何拼接与输出（惰性负样本）
    """
    q = params.get("q", "")
    page = params.get("page", "")
    ident = params.get("id", "")

    # --- LFI：page 被当文件路径拼接，逃出根目录即读到系统文件 ---
    if page:
        content, escaped = _read_page(page)
        if escaped:
            return 200, _page("file", f"<pre>{content}</pre>")

    # --- SQLi：q 直接拼进 SQL；语法错误会真的让数据库报错 ---
    rows, error = _search_rows(q)
    if error:
        return 500, _page("error", f"<pre>{error}</pre>")

    # --- XSS：q 原样回显（不转义）；page/doc/lang 不参与输出 ---
    return 200, _page(
        "search",
        f"<p>keyword: {q}</p>{_user_block(ident)}"
        f"{_render_results(rows)}{DOCS_SIDEBAR}",
    )


class LabHandler(BaseHTTPRequestHandler):
    server_version = "WebVulnLab/1.0"

    # 静默访问日志：靶场会被扫描器打上百次，日志刷屏没有价值
    def log_message(self, fmt, *args):  # noqa: A003
        return

    def do_GET(self):  # noqa: N802 (http.server 约定)
        parsed = urlparse(self.path)
        params = {k: v[0] for k, v in parse_qs(parsed.query).items()}
        path = parsed.path or "/"
        identity = _lab_identity(dict(self.headers.items()))

        if path == "/":
            status, body = _search_response(params)
        elif path == "/search":
            status, body = _search_page(params)
        elif path == "/account":
            status, body = _account_response(params, identity)
        elif path == "/health":
            status, body = 200, b"ok"
        elif path == "/.git/HEAD":
            status, body = 200, b"ref: refs/heads/main\n"
        elif path == "/.env":
            # 故意不暴露：负样本，检测器探到 404 就不该报
            status, body = 404, b"not found"
        elif path == "/.svn/entries":
            status, body = 404, b"not found"
        elif path == "/config.php~":
            status, body = 404, b"not found"
        elif path == "/.DS_Store":
            status, body = 404, b"not found"
        elif path == "/server-status":
            status, body = 404, b"not found"
        else:
            status, body = 404, b"not found"

        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class LabServer:
    """上下文管理器：`with LabServer() as lab: lab.url`。"""

    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        self._httpd = ThreadingHTTPServer((host, port), LabHandler)
        self._httpd.daemon_threads = True
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self.host, self.port = self._httpd.server_address[:2]

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def __enter__(self) -> "LabServer":
        self._thread.start()
        return self

    def __exit__(self, *exc_info) -> None:
        self.stop()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5)


def serve(host: str = "127.0.0.1", port: int = 0) -> LabServer:
    return LabServer(host, port)
