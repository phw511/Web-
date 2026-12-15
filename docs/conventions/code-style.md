# 代码规范（docs/conventions/code-style.md）

## 1. 分层与依赖

| 层 | 允许 import | 禁止 import |
|---|---|---|
| `contracts/` | 标准库、`models/schemas` | 任何实现、任何第三方 |
| `models/` | 标准库、pydantic | 任何其它项目模块 |
| `detector/`、`attacker/attacks/` | `contracts/`、`models/` | `requests`、`socket`、`application`、`web` |
| `authz/`、`budget/`、`evidence/`、`report/` | `contracts/`、`models/`、`infrastructure/` | `web/`、`detector/` |
| `infrastructure/` | `contracts/`、`models/`、`db/`、标准库、第三方驱动 | `application/`、`web/`、`detector/` |
| `application/` | `contracts/`、`models/`、`infrastructure/`、`config` | 任何具体实现（detector/agent/attacker/evidence/web）、`requests` |
| `lab/` | `contracts/`、`models/`、标准库 | `web/` |
| `bootstrap.py` | 全部（组合根，唯一例外） | — |
| `container.py` | `bootstrap`、`config`、`contracts`、`agent.llm_agent` | 具体实现的构造（一律交给 bootstrap） |
| `web/`、`cli.py` | `container`、`contracts`、`models` | 具体实现 |
| `pipeline.py` | 仅兼容垫片，re-export `application.scan_service` | — |

违反以上任一行的 import，评审直接打回；`tests/test_architecture.py` 会用 AST 自动检查
`application` / `contracts` / `detector` / `report` / `agent`（v1.1.4 新增）五层的越界依赖，以及
"`report/` 与 `web/routers/` 不得出现 SQL"。

补充（v1.1.4）：`agent/openai_llm.py` 是唯一对外发 LLM 请求的适配器，它必须
调用 `validate_llm_base_url()` 做 https + 内网/保留地址校验，并使用内置禁重定向
opener（`_open_no_redirect`），不得退回裸 `urllib.request.urlopen`。

## 2. 命名

| 对象 | 规则 | 例 |
|---|---|---|
| 模块 | 小写下划线 | `rule_agent.py` |
| 类 | PascalCase | `AttackExecutor` |
| 契约抽象 | 名词，不加 `I`/`Base` 前缀（除 `BaseDetector` 历史命名） | `Authorizer`、`Transport` |
| 实现 | 抽象名 + 具体限定 | `RequestsTransport`、`FileEvidenceStore` |
| 常量 | UPPER_SNAKE | `DIFF_THRESHOLD`、`KIND_TIME` |
| 证据 kind | 小写下划线 | `budget_exceeded` |

## 3. 函数与异常

- 单个函数 ≤ 60 行；超过就拆私有方法（`_check_time`、`_save_decision`）；
- 一个函数只做一件事：`run_scan` 只编排，判定规则放 `BudgetGuard`/`AuthorizerService`；
- 异常必须带**可读中文原因**，且区分"用户错误"与"系统错误"：

| 场景 | 异常 | HTTP |
|---|---|---|
| 未授权/未注册/过期 | `EgressDenied` | — |
| 业务规则不允许（自审、重复执行、INCONCLUSIVE 签署） | `AuthorizationError` | 400 |
| 审批角色不足 | `ApprovalForbidden`（`AuthorizationError` 子类） | 403 |
| 预算超限 | `BudgetExceeded`（带 `kind`） | 视 kind 上抛 |
| 找不到记录 | `ValueError` | 400 |

- 禁止裸 `except:`；捕获后必须有注释说明"为什么可以继续"（如检测器里的网络异常 → 该参数跳过）。

## 4. 注释与文档字符串

- 模块顶部 docstring 写**职责边界 + 不可违反的约束**（例：`egress.py` 写"所有出站必经此类"）；
- 内部注释解释**为什么**，不复述代码（"先校验再记账，因为被授权拦下的请求不该消耗预算"）；
- 任何"看起来奇怪"的顺序（先写证据后改 DB）必须留一句理由。

## 5. 类型与数据

- 跨层数据只用 `models/schemas.py` 的 pydantic 模型，禁止传裸 dict 当契约；
- 新增字段必须有默认值（保证旧数据/旧调用可用），例：`HttpSpec.context = "probe"`；
- 可空的"数量/指标"用 `None` 表示"未度量"，不用 `0`（FN 的口径就是这条）。

## 6. 前端

- 组件只做展示与调用 API，不写业务判定（角色可见性只是"别让人白点"，后端必须再校验）；
- 错误提示优先显示后端 `detail`，不要只显示状态码；
- 不引入重型 UI 框架；样式沿用 `App.vue` 的极简约定。

## 7. 文件与编码

- Python/Vue/Markdown 一律 UTF-8；
- **`.cmd` / `.ps1` 一律只用 ASCII**（`cmd.exe` 按 OEM 代码页解析、PS 5.1 无 BOM 按 ANSI 读，
  中文会把整行拆坏——本项目已踩过这个坑）；
- 行宽 100 字符以内，缩进 4 空格（Python）/ 2 空格（JS、Vue）。

## 8. 并发与安全（v1.0.1 新增，均为踩过坑后定下的硬规则）

- **数据库只经 `Database`**：不要自己 `sqlite3.connect()`。`Database` 内部持一把
  `RLock`，并在连接上开了 WAL + `busy_timeout`；绕开它就没有互斥。
  `check_same_thread=False` 只是"允许"跨线程，**不做任何串行化**。
- **复合操作必须整体持锁**：`FileEvidenceStore.append()` 是"读链头 → 算哈希 → 追加 →
  更新索引 → 更新锚点"，中间任何一步被别的线程插进来，链就分叉。
  写新的"读一次再写一次"逻辑时，先问一句"两个线程同时跑会怎样"。
- **网络发送必须用 `send_pinned(spec, ip)`**：`ip` 必须是出口层刚校验过的那个。
  传 hostname 回去让底层再解析一次，等于把 TOCTOU 洞又打开。
- **不要 `trust_env=True`**：环境代理会替我们解析域名，让 SSRF 校验失效。
- **路径比较前先规整**：任何"前缀匹配授权范围"的地方都要先 `normalize_scope_path()`，
  并拒绝 `..` 段（含多重百分号编码）。
- **安全相关的默认值必须让服务起不来**：默认密钥、默认口令、默认关闭的鉴权，
  一律在入口处抛异常，不要只打日志。告警会被忽略。
- **检测器宁可漏报不可误报**：关键字表只收"只有报错才会出现"的短语，
  产品名（mysql / sqlite / nginx）不是证据；基于长度/计时的判据必须有对照与复验。

## 9. 判定口径（v1.0.2 新增）

- **同一件事只能有一份判定实现**。检测器与攻击函数都要回答"这个响应算不算命中"，
  就必须调用同一个函数。各写一份阈值不会立刻出错，只会让两边慢慢分叉，最后同一
  个页面上给出相反结论——而用户看到的是攻击函数那一份。
- **探测载荷放契约层**（`contracts/verdict.py`）。载荷不是实现细节，它决定了"什么
  样的响应算证据"。散在检测器和攻击函数里各一份，改一处忘一处就会漏检。
- **差异判定必须带复验**：同一请求重放两次拿不到逐字节相同的响应，这个页面就
  不适合用长度/内容差异作证据。宁可漏报——误报会让使用者直接关掉告警。
- **不要用"通用语法字符"当特征**。`=`、`<`、`/`、`"` 在 HTML 里到处都是。特征必须
  是"只在该文件/该错误里才会出现"的短语。反面教材：`config_probe` 曾用 `"="` 判
  `.env` 泄露，结果任何 200 页面都命中，而 `matched` 直接决定结论是"已复现"。
- **靶场不许按检测器的载荷字面量分支**。靶场要像真实应用一样执行 SQL、渲染模板、
  归一化路径，让判据来自语言语义。`if "1'='1" in q` 这种写法测出来的 100% 是自证。
  `tests/test_lab_semantic.py` 有 AST/正则守卫，会拦住这类回退。
- **判定的失败必须能解释**。`verify()` 返回 `False` 不够，要说清是第几条记录的哈希
  不符、还是锚点不一致（`verify_report()["reason"]`）。评审方不该靠猜。
