# 变更清单

## v1.1.1（2026-12-10）：可信度修复（D1–D7）

> 基准：`Web--main-v1.1.0.zip`。实测：`232 passed, 1 skipped`（新增 48 个判定
> 自测用例）；`lab-eval` 仍为 TP=5/FP=0/FN=0/TN=10，但越权那条现在走的是
> **双身份对照**而不是单身份猜测。

这一版不加检测能力，只修"结论不可信"的七处缺陷。共同特征是：测试全绿、
指标漂亮，但报告会给出错误答案。

### D1（高）验证攻击发往错误地址

`scan_service._execute_and_conclude` 固定用 `target.url + target.base_params`
构造攻击请求，候选自己的 `endpoint`/`parameter` 从未被使用。爬虫在
`/search?x=` 上发现的真实 XSS，验证时被发到站点首页，结论必然是"证据不足"。
内置靶场 5 个洞都在根路径上，所以靶场评测发现不了。

- `FindingCandidate` 增 `endpoint_params`（迁移 v4 落库，仓储边界解析 JSON）；
- 新增 `_attack_base()`：**用候选的端点和参数**构造攻击请求，旧候选（空参数）
  退回目标注册参数，行为兼容；
- 决策上下文改为携带候选的整组参数，Agent 看到的请求与真实发出的请求一致；
- 新增 `tests/test_subpage_and_idor.py::test_subpage_vulnerability_attack_goes_to_subpage`：
  起一个"洞在 `/search`"的站点，断言攻击请求的 URL 与参数都落在子页面上；
- 再增 `::test_subpage_attack_observed_by_server`：从**站点视角**复核。测试站点自己
  记录每条收到的请求（路径/参数/头），断言带攻击标记头的流量**全部**落在 `/search`、
  带的是候选参数 `x` 而非注册参数 `q`、且确实携带载荷。理由：上一条读的是平台自己的
  `attack_runs.request`，那是编排层构造的 spec，D1 的原始症状恰恰是"平台以为打对了、
  站点根本没收到"——只有两个视角都对上才算修好。
  检测阶段的探测包与攻击包用同一个金丝雀，无法按内容区分，因此由**测试**包装
  `send_attack` 注入标记头；没有把标记头做进产品（携带"我是攻击流量"的抬头会让
  WAF 一眼识别，反而削弱检测能力）。
  变异验证：把 `_attack_base` 换回"固定打根地址 + 注册参数"的旧实现，这两条测试
  分别报"验证攻击没有打到子页面"和"攻击请求打到了非候选路径 `['/']`"。

### D2（高）转义回显被当成"服务端解析了载荷"

`payload in body` 在站点做 HTML 转义后失效，而特征词（`file:///etc/passwd`、
`7*7`）仍留在转义后的回显里，于是安全站点被确认了 XXE 与 JWT。

- `verdict.py` 增 `_normalized()`（多轮 HTML 反转义 + 空白折叠）、
  `residual_text()`（先剔除回显再比对）、`evaluated_verdict()`（三步判定）；
- 特征词收紧：删 `groups=`、裸 `admin`、`rce`（`resource` 的子串）、载荷自带的
  `7*7` 与文件路径；SSTI 改用 `wvxss7k49`（标记与求值结果相连）；
- 全部检测器与攻击函数改用同一入口，`auth_config_probe` 的 JWT 分支修掉
  "算了 `reflected` 却没用"的断言错误；
- 新增 13 类检测器的"必中/不误报"矩阵，以及 S1–S3 三种安全站点形态
  （HTML 转义 / URL 编码 / 带换行缩进）的参数化用例。

### D3（高）越权检测没有身份概念

原判据是"换个 id 响应不同"，单身份下任何公开目录都会被报越权，且攻击函数
复用同一判定，把"疑似"写成"已确认"。

- 目标注册支持 A/B 两套凭证（`auth_headers_a/b`，迁移 v4）；凭证由**出口**注入，
  不进入 `HttpSpec`/证据链；
- 新增 `CandidateState.SUSPECTED`：不可签署、不计入 TP；
- IDOR 判定两层：对象性（换 id 内容变）+ 越权性（身份 B 读到同一对象且逐字节一致）；
  无 B 身份 → 最高 SUSPECTED；B 被拒/内容不同 → 不命中；
- `AttackResult.suspected` 把"疑似"传达到结论层；`identity_configured()` 防止
  "B 没配置却拿匿名请求和匿名请求比"的假阳性；
- 靶场加 `/account`（有归属校验）与 `X-Lab-User` 身份头，`lab-eval` 注册 alice/bob；
- 前端注册页增加两套凭证输入与 A/B 标识。

### D4（中）无真值集时指标自证

原实现 `TP=已确认数`、`FP=已排除数`，而全项目没有任何代码会写"已排除"，
于是 FP 恒为 0、误报被显示成 TP。

- 无评测运行：`TP/FP/FN/TN/PRECISION/RECALL` 一律 `None`（未度量）；
- 新增结论分布：`CONFIRMED / SUSPECTED / INCONCLUSIVE / REJECTED / PENDING`；
- MD/HTML/文本报告与前端全部改口径，`0` 与"未度量"不再混用。

### D5（中）联合/堆叠/时间型把"回显变长"当注入

- 联合/堆叠型改为与**等长惰性对照载荷**比较（长度相同，差异才可能来自 SQL 语义）；
- 时间型只看耗时（`timing_verdict`），探测与重放都要显著超过基线；
- 判定仍要求重放逐字节一致，与既有严格口径一致。

### D6（中）严重度与筛选/导出

- `severity_of(vuln_type)` 类型基线 + 状态修正（疑似/证据不足在展示上降一档）；
- `metrics.by_severity`、每条 findings/conclusion 带 `severity`；
- `Stats.vue` 增严重度环形图，13 类配色补全；`Scans.vue` 增结论/严重度/类型/关键字
  筛选、列排序、JSON 导出（复用 `/api/reports/{id}?format=json`）。

### D7（低）重复与死代码

- 删除 `server_side.py`/`template_deser.py`/`server_side_probe.py`/
  `auth_config_probe.py` 里重复的 import 与重复判断；
- 删除 `agent/select.py` 中"按信号标签选函数"的死分支（每类只有 1 个函数，
  该分支永不执行），并更新对应测试为"选择确定、取注册顺序第一个"。

### 测试口径修正

- `test_private_ip_blocked_unless_flagged`：原用例提交与审批都写 `allow_private=True`
  再断言 200，名不副实。现在断言"未声明内网地址 → 审批拒绝 + 出口拒绝发包"，
  另加"声明后放行"的对照用例。

### 前端构建与依赖锁定（实测，产物不入库）

在临时副本（`frontend/` 的拷贝）里重跑，确认 D6 改的三个视图仍能编译：

| 项 | 实测值 |
|---|---|
| `package-lock.json` | lockfileVersion 3，81 个条目（80 个依赖全部带 integrity），40 705 字节，**随仓库提交** |
| `npm ci` | 33 个包，`node_modules` 40 MB，3 s（本地缓存命中） |
| 版本 | vue 3.5.47 / vue-router 4.6.5 / vite 5.4.21 / @vitejs/plugin-vue 5.2.4 / rollup 4.70.2 / esbuild 0.21.5 / Node v22.23.4 |
| `vite build` | 39 模块，634 ms |
| 产物 | JS 123.16 kB（gzip 48.01 kB）、CSS 4.05 kB、index.html 0.27 kB |

`node_modules`、`dist`、`frontend/dist` 仍在 `.gitignore` 中，不入库。

**可复现性证据**：`npm install`（按范围解析）与 `npm ci`（按 lock 安装）两次构建的产物
文件名完全相同——`index-B5GWzxA0.js` / `index-BVx1Pbio.css`。Vite 的产物名带内容哈希，
文件名一致即内容一致，说明 lock 锁住的依赖树确实能重建出同一份前端。

`package.json` 里的范围写法（`^3.4.0` 等）保留不变：lock 负责"装到哪一版"，
`package.json` 负责"允许哪一段"。升级依赖时用 `npm update`，并一并提交新的 lock。

顺带修一处 lock 落了也没用的地方：`Dockerfile.frontend` 原来只 `COPY
frontend/package.json` 就 `npm install`，lock 还没进构建上下文，镜像里装的仍是按范围
解析的版本。改为 `COPY frontend/package.json frontend/package-lock.json` + `npm ci`。
（本机无 Docker，这条只做了静态修改，未跑 `docker compose build` 验证。）

## v1.1.0（2026-12-09）：扫描能力扩展

> 基准：`Web--main-v1.0.2.zip`。实测：`182 passed`；`lab-eval` 仍为
> TP=5/FP=0/FN=0/TN=10；真爬虫/8 类新漏洞/Agent 上下文均有专项测试。
> 决策理由见 `ADR-0013`。

### P0（本轮评价发现的两处）

| # | 缺陷 | 实测 | 修法 |
|---|---|---|---|
| P0-1 | 预算状态是实例单值，并发扫描互相重置 deadline/rounds | A 用满 10 轮后 B 开局，A 的第 11 轮被放行 | 按 scan_id 分桶；请求数仍按目标、并发槽仍全局，各自作用域对应计划书 |
| P0-2 | 攻击未复现直接标 REJECTED | "没打中"被当成"漏洞不存在"，过度断言 | 改 INCONCLUSIVE（不签署）；只有人工否决才 REJECTED |

### 能力增强

- **站点发现**：新增 `webvuln/discovery/`（ScopeCrawler + NullDiscoverer），
  解析链接查询串与表单字段，同域 + scope + 深度/页数上限，全走唯一出口。
  发现结果写进证据链，编排层把端点交给检测引擎。
- **载荷深化**：SQLi 增加联合/堆叠/时间型；XSS 增加事件属性/HTML 实体/
  javascript: 变体；LFI 增加 URL 编码/双重编码/冗余点；配置泄露增加 7 条路径。
  所有载荷在 `contracts/verdict.py` 单点定义。
- **新增 8 类漏洞**：SSRF、命令注入、XXE、CORS、JWT、开放重定向、SSTI、
  反序列化，各配 detector + attack function，走白名单与人工审批分级。
- **Agent 强化**：规则 Agent 按证据信号标签选载荷变体（新增 `agent/select.py`）；
  LLM prompt 携带原始 request/response 摘录，缓存键包含证据，降级路径透传上下文。
- **误报防线**：新增 `is_merely_reflected()`——载荷原文被回显不算证据，
  堵住新类型在 XSS 洞上的 5 个误报（与 v1.0.1 config_probe 同类问题）。

## v1.0.2（2026-12-08）：结论正确性与真值可信度

> 基准：`Web--main-v1.0.1.zip`。
> 实测：`164 passed`、`lab-eval` 得到 TP=5/FP=0/FN=0/TN=10、`rollback drill` 通过。
> 审计过程见 `docs/AUDIT-round2-2026-12-08.md`，决策理由见 `ADR-0012`。

这一版同样不加功能。v1.0.1 修的是"系统行为异常"的缺陷；这一版修的是
**"系统照常运行、指标照常漂亮，但结论是错的"**那一类——只能靠读代码和构造反例发现。

### 致命（会产出错误结论）

| # | 缺陷 | 实测 | 修法 |
|---|---|---|---|
| E-01 | `config_probe` 的判据含 `"="` | 任何返回 200 的 HTML 页面都判 `matched=True`（每页都有 `class="x"`），进而被标记为 `CONFIRMED` / `REPRODUCED` | 按路径选"只在该文件里才会出现"的特征短语；通用语法字符不作证据 |
| E-02 | 判定口径三处不一致 | 检测器 20%+复验、SQLi 攻击函数 20% 无复验、IDOR 15%。同一页面可同时得到"不是注入"与"已复现" | 载荷与判定统一到 `contracts/verdict.py`，四处调用同一函数 |

### 严重（真值可信度 / 证据强度）

| # | 缺陷 | 实测 | 修法 |
|---|---|---|---|
| E-03 | 靶场按检测器载荷字面量分支（`if "1'='1" in q`） | `TP=5/FP=0` 是同源自证；语义等价载荷 `' AND 1=1 -- ` 落不到同一分支 | 靶场改为真 SQLite 查询 / 真模板渲染 / 真 `normpath` 路径拼接 |
| E-04 | 载荷缺尾部注释符 | `' AND '1'='1` 拼进 `LIKE '%{input}%'` 后变成 `'1'='1%'`，恒假；恒真恒假都返回 0 行 | 改为 `' AND '1'='1' -- `，注释掉模板残留 |
| E-05 | 锚点与链同库 | 能改链的人通常也能改 `evidence_anchor` 表，两边一致即通过 | 锚点迁到证据目录之外的独立文件 + Ed25519 签名 |
| E-06 | 删锚点文件即退回"首次运行" | 截断检测一句话绕过 | 只有空链允许无锚点；其余判失败，需显式 `rebuild()` |
| E-07 | 回滚快照不含锚点 | "备份 → 继续写入 → 恢复"后 `verify()` 误报证据被篡改 | 快照/恢复包含 `evidence.anchor.json` |

### 真值集与测试

| 项 | v1.0.1 | v1.0.2 |
|---|---|---|
| 真值集条目 | 13（5 正 + 8 负） | **15（5 正 + 10 负）** |
| TP / FP / FN / TN | 5 / 0 / 0 / 8 | **5 / 0 / 0 / 10** |
| 测试 | 106 / 23 文件 | **164 / 27 文件** |

新增两条 config 负样本（`.env`、`server-status` 均返回 404），使每种漏洞类型都有
正负样本对照（`test_truth_set_covers_both_positive_and_negative_for_each_type` 守卫生效）。

### 为什么精确率仍是 100%

顺序是**先让误报暴露，再修掉误报**：靶场语义化后，`config_probe` 的 `"="` 判据
在正常页面上立刻命中；旧关键字表在同一靶场上报出 4 个误报。先加严测试、再看指标。

同时如实降级结论：`100%` 仍**不可外推到真实系统**——靶场与检测器同一作者，负样本
10 条中有 7 条是同一页面的惰性参数（`lang`/`doc`），另外 3 条是 404 路径。这一条写在 `eval/truth-set.md` 与 `COMPLETION.md` §7。

---

## v1.0.1（2026-12-08）：缺陷修复

> 基准：`Web--main-v1.0.0.zip`。
> 实测：`106 passed`、`lab-eval` 得到 TP=5/FP=0/FN=0/TN=8、`rollback drill` 通过。
> 完整审计过程与复现方法见 `docs/AUDIT-2026-12-08.md`，决策理由见 `ADR-0011`。

这一版不加功能，只修 v1.0.0 复核出的缺陷。**它们不属于"环境缺失导致未验证"那一类**
（无 Docker / 无 node / 无 API key），而是本机就能复现的功能性错误。

### 致命（会丢数据 / 破坏核心承诺）

| # | 缺陷 | 实测 | 修法 |
|---|---|---|---|
| D-01 | 共享 `sqlite3.Connection` 无互斥 | 8 线程 480 条只落库 **84** 条，7 个异常 | `RLock` 包住所有语句 + WAL + `busy_timeout` |
| D-02 | `append()` 的 `prev_hash` 读改写非原子 | 6 线程 120 条只写入 **29** 条，`verify()`=**False** | `append()` 整体持锁，记录数增量维护 |
| D-03 | `jwt_secret` 默认值被静默接受 | 用 `change-me-in-production` 可签出 `role=admin` 令牌并被接受 | `Settings.validate_security()` 在 Web 入口拒绝启动 |

### 严重（可绕过的安全判定）

| # | 缺陷 | 实测 | 修法 |
|---|---|---|---|
| D-04 | 授权范围用字符串前缀比较 | `/api/../admin`、`/api/..%2fadmin` 等 **5/5 全部放行** | `normalize_scope_path()`：解码到不动点 + 按段拒绝 `..` |
| D-05 | SSRF 的 TOCTOU | 校验一次 IP、发包再解析一次；DNS 可在两次之间换答案 | `Transport.send_pinned()` 用 `pinned_dns` 钉住已校验 IP |
| D-05b | 环境代理绕过 SSRF 校验 | 钉到 `127.0.0.1` 的请求仍被 `http_proxy` 转发到远端 | `RequestsTransport` 默认 `trust_env=False` |
| D-06 | SQLi 检测器误报 | 页面写 "Powered by MySQL" 必误报；动态长度页面 **5/30** 次误报 | 删裸产品名关键字；布尔候选要求重放响应逐字节相同 |
| D-07 | 哈希链不防尾部截断 | 10 条删到 6 条，`verify()` 仍 **True** | 新增 `evidence_anchor` 表（migration v2），`verify()` 比对 |

### 工程

| # | 缺陷 | 修法 |
|---|---|---|
| D-08 | 导入 `webvuln.web.app` 即建库建目录 | 改为 PEP 562 `__getattr__` 懒加载 |
| D-09 | 基线请求在参数循环内重发 | 移到循环外，5 参数从 20 请求降到 7 |

### 真值集与测试

| 项 | v1.0.0 | v1.0.1 |
|---|---|---|
| 真值集条目 | 10（5 正 + 5 负） | **13（5 正 + 8 负）** |
| TP / FP / FN / TN | 5 / 0 / 0 / 5 | **5 / 0 / 0 / 8** |
| 测试 | 73 / 16 文件 | **106 / 23 文件** |

新增非定制负样本（`docs/AUDIT-2026-12-08.md` M-01）：默认页带真实站点常见的
`Powered by MySQL 8.0 · SQLite 3.42` 页脚与数据库说明侧栏，新增 `doc` 惰性参数。
**有效性已验证**：用旧关键字表跑同一靶场，检测器报出 `q, page, id, lang, doc`，
其中 4 个是误报；换新表后只剩 `q`。

同时删除了一条虚的负样本（`idor` + `lang`——`IDORDetector.alt()` 根本不处理
`"zh"` 这类值，这条 TN 从未被真正检验），改为 `doc="1"`（数字值，会被真的探到）。

测试里写死的 `(5,0,0,5)`、`user_version == 1`、`len(entries) == 10` 全部改为读常量——
真值集一扩容就误报，这正是"改测试让它变绿"的入口。

### 兼容性

- CLI 命令、HTTP API 路径、`Container` 属性名**全部不变**；
- `Transport.send()` 仍是抽象方法，老实现与测试替身无需改动
  （`send_pinned()` 是带默认实现的钩子）；
- 数据库迁移自动升到 v2，旧库直接可用，不丢数据；
- **唯一的行为变化**：未配置 `WEBVULN_JWT_SECRET` 时 Web 服务不再启动。

---

## v1.0.0（2026-12-08）：完成态

> 基准：`Web--main-v0.3.0-intermediate.zip`（中间版）。
> 实测：`73 passed`、`lab-eval` 得到 TP=5/FP=0/FN=0/TN=5、`rollback drill` 通过。
> 证据见 `eval/evidence-2026-12-08.md`。

### 一、先修掉的 3 个"包起来但跑不通"的缺陷

中间版从未在本机跑过测试，解压后 `pytest` 直接崩：

| # | 缺陷 | 表现 | 修法 |
|---|---|---|---|
| 1 | `truth_entries.exists` 用了 SQL 关键字做列名 | `Database()` 建表即 `OperationalError`，全项目起不来 | 列名改为 `is_vulnerable`（`db/database.py`、`db/migrations.py`） |
| 2 | 中危"批准后执行"把 `candidates` 行 dict 传给攻击函数 | 一点"批准执行"就 `AttributeError`，中危永远无法验证 | `_as_candidate()` 统一转成 `FindingCandidate` |
| 3 | `attacks/__init__.py` 漏登记 IDOR / 配置暴露攻击函数 | 检测器报了也只会 `candidate_suspended`，表现为漏报 | 补齐 5 个 `import` |

另有 2 处"逻辑对但口径错"的修正：评测结果入库后未把 `metrics` 提层（报告 FN 永远 null）、
`agent_mode=llm` 缺 provider 时静默退回规则 Agent（改为显式报错）。

### 二、新增能力

| 能力 | 落点 | 验证 |
|---|---|---|
| 真值集评测（TP/FP/FN/TN + 精确率/召回率） | `application/evaluation_service.py`、`infrastructure/repositories.py`（TruthRepository / EvaluationRunRepository） | `tests/test_evaluation.py`（7） |
| 内置离线靶场（源码级真值，不依赖 Docker） | `webvuln/lab/{target,truth,runner}.py` | `tests/test_lab_end_to_end.py`（3） |
| CLI：`register-target` / `approve-target` / `truth-load` / `truth-eval` / `lab-eval` / `lab-serve` | `webvuln/cli.py` | 手工实测（见 eval 证据） |
| 前端统计页（零依赖内联 SVG：类型分布 + 状态环形图 + KPI） | `frontend/src/views/Stats.vue`、`main.js`、`App.vue` | 未编译（见 COMPLETION §7） |
| 证据页展示 manifest（加密/签名/验签结果） | `frontend/src/views/Evidence.vue` | 同上 |
| 回滚演练自动化（快照→篡改→恢复→校验） | `scripts/rollback.py` | `rollback.py drill` 实测通过 |
| 演示密钥生成 | `webvuln/evidence/keygen.py` | `tests/test_evidence_protection.py`、`test_conclusion_signing.py` |

### 三、分层重构（高内聚低耦合）

| 变化 | 之前 | 现在 |
|---|---|---|
| 装配 | `container.py:38` 一行 300+ 字符的"上帝装配行" | `bootstrap.build_components()` 分步装配，`Container` 只做属性门面 |
| 编排 | `pipeline.py` 同时做编排 + 写 SQL + 状态机 | `application/scan_service.py` 只编排；SQL 全部下沉到 `infrastructure/repositories.py` |
| 依赖方向 | `pipeline` import `DetectorEngine`/`AttackExecutor` 具体类 | 只依赖 `contracts.detector.DetectorEngineContract`、`contracts.attack.AttackExecutorContract` |
| 待签载荷 | 应用层 import `evidence/signer.py` | 上移到 `contracts/signing.py`（"签什么"唯一） |
| 路由 | `approvals`/`conclusions`/`scans` 自己写 SQL | 一律走仓储，路由只做鉴权与转发 |
| 守卫 | 靠人记规范 | `tests/test_architecture.py` 用 AST 静态检查（8 条） |

兼容性：`webvuln/pipeline.py` 保留为 `ScanService` 的垫片；`Container` 的属性名
（`c.pipeline`、`c.evidence`…）不变；对外 CLI/API 路径不变；旧测试 35 条继续全绿。

### 四、版本与文档

- 版本号统一 `1.0.0`（`config.py`、`__init__.py`、`evidence/store.py`、`frontend/package.json`）
- 新增 ADR-0009（分层与组合根）、ADR-0010（离线靶场作真值来源）
- 更新 `README.md`、`docs/COMPLETION.md`、`plan.md`、`global.md`、`tasks/`、`eval/truth-set.md`、
  `release/rollback.md`、`design/spec/{contracts,data-model}.md`、`docs/conventions/code-style.md`
- `中间版本说明.txt` 保留为历史记录（其"未完成"结论已被本版本取代）

---

## v0.2.0（历史）：批次 1 代码 + 批次 2 文档

> 版本：0.2.0　基准：`Web--main`（你桌面那份的全量文件）

>
> **批次 1（代码/测试/脚本）已在你机器上实测通过**：
> `pytest -q → 35 passed, 1 warning in 11.96s`；`sim-demo → candidates=2 / auto_executed=2 / finished`。
>
> **批次 2（六项交付文档）** 在本文第七节，全部数字取自上述实测结果（不再有"文档超前于代码"）。

## 一、怎么用（**合并覆盖，不要删除原目录**）

> ⚠️ 本目录只含"改动过的文件"，**不含**未改动的 `__init__.py`、`db/`、`detector/` 等。
> 所以只能"覆盖同名文件"，**不能**先删掉原项目的 `webvuln/` 再拷过去。

## 一、怎么用（**合并覆盖，不要删除原目录**）

> ⚠️ 本目录只含"改动过的文件"，**不含**未改动的 `__init__.py`、`db/`、`detector/` 等。
> 所以只能"覆盖同名文件"，**不能**先删掉原项目的 `webvuln/` 再拷过去。
>
> ⚠️ 四个脚本（`.cmd` / `.ps1`）**刻意只用英文字符**：`cmd.exe` 按系统代码页
> （中日文环境是 932/936）读取批处理，`.ps1` 在 PowerShell 5.1 下无 BOM 也按 ANSI 读，
> 写中文会导致整行被拆坏。要改脚本请保持 ASCII。

**第 1 步：合并覆盖到项目（自动备份 `.bak-v01`）**

```powershell
cd D:\OneDrive\ドキュメント\deepseek-harness\default-workspace\web--main-upgrade

.\scripts\apply-upgrade.cmd "C:\Users\Lenovo\Desktop\Web--main" dry   # 预演，只看清单
.\scripts\apply-upgrade.cmd "C:\Users\Lenovo\Desktop\Web--main"       # 真写
```

> 不想用脚本也可以纯手抄（最不容易出岔子）：
> ```cmd
> cd /d D:\OneDrive\ドキュメント\deepseek-harness\default-workspace\web--main-upgrade
> xcopy webvuln   C:\Users\Lenovo\Desktop\Web--main\webvuln   /E /Y /I
> xcopy tests     C:\Users\Lenovo\Desktop\Web--main\tests     /E /Y /I
> xcopy frontend  C:\Users\Lenovo\Desktop\Web--main\frontend  /E /Y /I
> xcopy scripts   C:\Users\Lenovo\Desktop\Web--main\scripts   /E /Y /I
> copy  requirements.txt C:\Users\Lenovo\Desktop\Web--main\
> ```

**第 2 步：验证**（在项目根目录）

```powershell
cd C:\Users\Lenovo\Desktop\Web--main
python -m pip install -r requirements.txt
.\scripts\verify.cmd
```

**第 3 步**：把 `verify.cmd` 的完整输出贴给我，我据此写批次 2 的文档（只写"已验证"的事）。

**手动方式**：把本目录下的 `webvuln/`、`tests/`、`frontend/`、`scripts/`、`requirements.txt`
逐个覆盖到 `C:\Users\Lenovo\Desktop\Web--main\` 对应位置（同名替换，其余保留）。

> 若已有 `data/app.db` 与 `evidence/chain.jsonl`：建议先备份再删掉重建（见下文"兼容性"）。
> 只是快速验证的话，直接删即可。

## 二、新增文件

| 文件 | 作用 |
|---|---|
| `webvuln/contracts/budget.py` | 预算契约：`BudgetExceeded` 异常 + `BudgetGuardContract` 抽象（四项口径唯一来源） |
| `webvuln/budget.py` | `BudgetGuard` 实现：时长/轮次/请求数/并发四闸；`NullBudget` 供离线模拟使用 |
| `webvuln/agent/llm_agent.py` | 可插拔 LLM Agent（M3b 骨架）+ `ScriptedLLM`（脚本化、**不触网**） |
| `tests/test_llm_agent.py` | LLM Agent 白名单校验 / 决策来源 / 降级路径测试（不触网） |
| `scripts/verify.ps1` | 一键校验：语法编译 + pytest + 离线演示 |
| `requirements.txt` | 移到仓库根（原 `docs/requirements.txt` 是 Dockerfile 找不到的那个） |

## 三、修改文件

| 文件 | 改了什么 | 对应计划书条目 |
|---|---|---|
| `webvuln/config.py` | 新增 `app_version`、`agent_mode`；四项预算与版本全部支持环境变量覆盖 | 5.2、9 章 |
| `webvuln/models/schemas.py` | `HttpSpec.context`（probe/attack）、`EvidenceRecord.app_version` | 5.2、4.1 |
| `webvuln/authz/egress.py` | 新增 `send_attack()`：标记 `context=attack`、按目标计数、**发包前**拦截 | 9 章请求数上限 |
| `webvuln/authz/service.py` | 新增 `assert_approval_allowed()`：中危→approver、高危→signer 的唯一判定处 | 4.1 |
| `webvuln/attacker/executor.py` | 并发信号量（经 BudgetGuard）+ 攻击流量走 `send_attack` | 9 章并发上限 |
| `webvuln/attacker/attacks/*.py` | 三个攻击函数改调 `gateway.send_attack()` | 4.2 |
| `webvuln/evidence/store.py` | 写入 `app_version`；`manifest()` 扩成逐条索引（含 conclusion_ids / signature 预留位）；`verify_scan` 去掉 O(n²) | 5.2、10 章 |
| `webvuln/pipeline.py` | 时长/轮次强制；`stopped_budget`/`budget_exceeded`；`AgentDecisionError` 改为候选挂起；异常→`failed`；审批角色下沉 | 2.3、5.3、9 章 |
| `webvuln/container.py` | 接线 `BudgetGuard`、`app_version`、可选 LLM Provider | 3.1 |
| `webvuln/contracts/{authz,evidence,report}.py` | 补契约：`assert_approval_allowed`、`manifest`、`summary`/`metrics_global` | 3.1 契约唯一 |
| `webvuln/report/reporter.py` | 新增 `metrics_global()`：`/api/stats` 与报告层口径合一 | 2.3 可复现 |
| `webvuln/web/routers/{approvals,reports}.py` | 审批把角色传给服务层；stats 改调 reporter | 4.1、2.3 |
| `webvuln/web/app.py` | 版本号 0.2.0；health 带 `app_version` | 5.2 |
| `webvuln/sim/runner.py` | 证据存储带 `app_version` | 5.2 |
| `tests/test_budget.py` | **只修测试自身的 bug**：建账号密码 `a1`/`s1` 不足 6 位（`UserService` 要求 ≥6），断言一字未改 | — |
| `frontend/src/{api.js,views/*.vue}` | 401 跳转、审批按钮按角色显示、审批理由非空校验、版本号 0.2.0 | F7 |
| `webvuln/__init__.py` | `__version__ = "0.2.0"` | — |

## 四、明确**没有**改的（避免误解）

- **没有**改任何测试断言来凑通过；改的只有 `test_budget.py` 里那两个短密码。
- **没有**改数据库表结构（`db/database.py` 原样），老库可直接用。
- **没有**真接 LLM API（按你的选择，只做可插拔骨架 + 不触网的 `ScriptedLLM`）。
- **没有**加第三方依赖（预算/并发/JWT 全用标准库）。
- **没有**动 `webvuln/db/`、`webvuln/detector/`、`webvuln/contracts/{agent,attack,detector,transport}.py`。

## 五、兼容性说明（会咬人的两点）

1. **证据链**：`EvidenceRecord` 新增 `app_version`。为了让**旧链仍然校验通过**，
   哈希计算时对空的 `app_version` 字段做了排除（`_body()`），所以老 `chain.jsonl`
   不会因为升级而"假篡改"。但如果你是拿新库跑新链，无需关心。
2. **扫描状态**：新增 `stopped_budget` / `failed` 两个值。旧数据里只有
   `running` / `finished`，不影响读取。若有前端/脚本按状态做全等判断，需要补这两个分支。

## 六、本批的验收口径（已实测）

| 期望 | 实测 |
|---|---|
| 9 个原有测试文件 + 1 个新增，全绿 | **35 passed, 1 warning in 11.96s** |
| 预算四项都真被执行 | `test_budget.py` 4 条全过 |
| 运行身份与 manifest 逐条索引 | `test_evidence_manifest.py` 4 条全过 |
| 离线演示仍能跑通 | candidates=2 / auto_executed=2 / status=finished |
| 证据链可独立校验 | `sim_out/evidence/chain.jsonl` 生成成功 |

唯一告警：`starlette.testclient` 对 httpx 的弃用提示（第三方，非本项目代码）。

## 七、批次 2：六项交付文档

| 勾选项 | 文件 |
|---|---|
| ① 需求 | `brief/requirements.md` |
| ② 规约 | `design/spec/contracts.md`、`design/spec/data-model.md`、`design/spec/behavior.md` |
| ③ ADR（含前置调研） | `design/adr/ADR-0001…0008`（8 篇，每篇都有"前置调研"） |
| ④ 项目级 Harness | `AGENTS.md`、`CONTRIBUTING.md`、`docs/conventions/{code-style,logging,observability}.md` |
| ⑤ Global / Plan / Tasks | `global.md`、`plan.md`、`tasks/README.md` + `tasks/T-01…T-10` |
| ⑥ 代码 + 评测证据 | 代码见批次 1；`eval/evidence-2026-11-11.md`、`eval/truth-set.md` |
| 索引 | `README.md`（仓库根，重写）、`docs/README.md`（改为迁移说明）、`docs/COMPLETION.md`（六项对照） |
| 交付配套 | `release/rollback.md`、`review/README.md` |

> 文档中所有"已验证"均指向 `eval/evidence-2026-11-11.md` 的原始输出；
> 未完成项统一列在 `docs/COMPLETION.md` 第 7 节。
