"""模拟传输层（离线，不触网）：语义站点 + 演示用参数配置。

## v1.1.2（健康项 1.2）：从"预置响应"改为"按语义求值"

v1.1.1 的实现按请求参数里的**载荷子串**分支返回预置响应
（`if XSS_PROBE in joined: 回显` / `elif "' AND '1'='2" in joined: 空结果`）。
它的问题不是"假"，而是"假得太像真的"：演示里报出来的每个漏洞，都只是这段
分支代码的镜像——检测器发什么，它就回什么，天然 100% 命中。
把这种结果写进报告，等于用同一段剧本演了两遍。

现在整份实现下沉到 `webvuln/lab/semantic_site.py`：SQL 真的进 SQLite、
路径真的过 `posixpath.normpath`、对象真的按主键取。演示因此与
`lab/target.py` 的真靶场同口径，且仍然完整离线：

- 不打开任何 socket（`SemanticSite` 是进程内的 `Transport`）；
- 出口层的授权校验照常生效（`EgressGateway` 只替换了最底层的发送实现）。
"""
from __future__ import annotations

from webvuln.lab.semantic_site import SemanticSite


class MockTransport(SemanticSite):
    """演示用站点：搜索页同时"查库 + 原样回显关键词"（SQLi + 反射型 XSS）。

    参数语义取自 `lab/target.py` 的默认页，保证"演示口径 = 靶场口径"：

    | 参数 | 服务端真的做什么 | 对应漏洞 |
    |---|---|---|
    | `q` | 拼进 SQL 查询，并原样回显到页面 | SQLi、反射型 XSS |
    | `page` | 拼进虚拟根下的文件路径 | LFI |
    | `id` | 按主键取用户记录、不校验归属 | IDOR |

    演示目标只注册 `q`，因此 `page` / `id` 保持可用但不会被探到——
    需要演示这两类时，把对应参数加进 `sim/runner.py` 的 `SIM_BASE_PARAMS`。
    """

    def __init__(self) -> None:
        super().__init__(
            {"q": ("sql", "echo"), "page": "path", "id": "object_ref"},
            base_url="http://127.0.0.1:8080",
        )
