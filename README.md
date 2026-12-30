# 基于 AI Agent 授权的 Web 漏洞自动检测与复核平台

> 对**已授权目标**自动检测 Web 漏洞 → AI Agent 从白名单攻击函数库中挑选"验证型模拟攻击"完成复核 → 人工签署形成可追溯、可追责的结论。
> 课程项目 · Python 3.10+ · 版本 **1.1.7**

| 项 | 现状（2026-12-20 实测） |
|---|---|
| 自动化测试 | **418 passed / 1 skipped（scipy 可选交叉校验未装）/ 0 failed，42 个测试文件、419 用例** |
| 账号与登录 | 登录页（校验/回车提交/密码显隐/429 锁定倒计时/过期提示）+ 自助注册页（默认「提交人」，按 IP 限流，`WEBVULN_ALLOW_REGISTRATION=0` 可关闭）+ 用户管理页（仅 admin：列表/新建/改角色/重置密码/删除；服务端保护"不能改删自己、不能动最后一名管理员"） |
| 真值集指标 | 离线靶场 TP=5 / FP=0 / **FN=0** / TN=10（15 条真值），精确率 100%、召回率 100%（Wilson 95% CI [56.55%, 100%]）；F1=100%、特异度=100%、完成率=100%（IDOR 走双身份对照确认） |
| 离线闭环演示 | `sim-demo` 跑通：findings=2、CONFIRMED=2、status=finished（无真值集，TP/FP 保持"未度量"） |
| 证据保护 | AES-256-GCM 信封加密（33/33 条密文）+ Ed25519 结论签名（5 条验签通过）——**须配置主密钥与签名私钥后才启用，Web 入口 fail-closed** |
| 跨组对照 v3.0 | 四态外部状态（CONFIRMED/NOT_CONFIRMED/INCONCLUSIVE/INCOMPLETE）、每样本预算 50 次 HTTP（全阶段）/10 次决策/300 秒（审批暂停）/并发 2、LLM 四条款（30s · 3 次尝试 2s→4s · 1024 Token · 剩余<30s 中止）、`WEBVULN_VULN_SCOPE` 范围开关 |
| 结论语义 | 已确认/疑似/证据不足/未完成/已排除（REJECTED）；TP/FP 仅由真值集评测给出（无评测即未度量） |
| 回滚演练 | `scripts/rollback.py drill` 一条命令跑完：快照→篡改→恢复→校验全通过 |
| AI Agent | 规则 Agent 为默认；LLM Agent 可插拔（离线 `ScriptedLLM`，**未接真实模型 API**） |

---

## 一、快速开始（Windows，本机实测命令）

```powershell
cd <解压后的项目目录>

# 1) 建虚拟环境（若本机 python 不在 PATH，可用任意 3.10+ 解释器创建）
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# 2) 语法检查 + 全量测试
.\.venv\Scripts\python.exe -m compileall -q webvuln tests
.\.venv\Scripts\python.exe -m pytest -q          # 期望：409 passed, 1 skipped（2026-12-20 实测）

# 3) 离线靶场一键评测（不联网、不需要 Docker，产出真值指标）
.\.venv\Scripts\python.exe -m webvuln.cli lab-eval --out .\lab_out --with-crypto

# 4) 离线闭环演示（不触网，产出可视化报告 + 证据链）
.\.venv\Scripts\python.exe -m webvuln.cli sim-demo --out .\sim_out

# 5) 回滚演练（快照→篡改→恢复→校验）
.\.venv\Scripts\python.exe scripts\rollback.py drill

# 6) 生成启动 Web / Docker 所需的四类密钥（v1.1.4；输出 UTF-8 的 .env，勿提交）
.\.venv\Scripts\python.exe scripts\gen_keys.py --out .env
```

Linux / macOS 把 `.\.venv\Scripts\python.exe` 换成 `.venv/bin/python` 即可。

> `scripts\verify.cmd` = 上面 2)+4) 的一键版；`scripts\apply-upgrade.cmd` 用于把补丁层合并覆盖到项目。
> 四个脚本**刻意只用 ASCII**：`cmd.exe` 按 OEM 代码页解析批处理，`.ps1` 在 PowerShell 5.1 下无 BOM 按 ANSI 读，写中文会把行拆坏。

## 二、四种入口（产物一致，互为复现证据）

```powershell
# A. 命令行
python -m webvuln.cli init-db
python -m webvuln.cli create-user -u admin -p admin123 -r admin
python -m webvuln.cli register-target --url http://127.0.0.1:9000 --param q=book --user sub1 --allow-private
python -m webvuln.cli approve-target --id <target_id> --user app1 --reason "授权材料齐全" --allow-private
python -m webvuln.cli scan --target <target_id> --user sub1
python -m webvuln.cli truth-load --file eval/truth-set-lab.json
python -m webvuln.cli truth-eval --scan <scan_id> --benchmark lab
python -m webvuln.cli replay --scan <scan_id>
python -m webvuln.cli report --scan <scan_id> --format md
python -m webvuln.cli verify-evidence          # 打印证据链 manifest

# B. Web（FastAPI；/docs 默认关闭，WEBVULN_WEB_DOCS=1 才开放）
#    注意：Web 入口 fail-closed——JWT 密钥、证据主密钥、Ed25519 签名私钥缺任一项都拒绝启动。
#    先按上面第 6) 步生成 .env，再在当前 PowerShell 载入（bash/zsh 用 set -a; . ./.env; set +a）：
Get-Content .env | ForEach-Object { if ($_ -match '^([^=]+)=(.*)$') { Set-Item -Path "Env:$($matches[1])" -Value $matches[2] } }
python -m webvuln.cli serve                    # http://localhost:8000（公开探针 /api/health 仅回 {"status":"ok"}）

# C. 前端（Vue3 + Vite，代理 /api → :8000）
cd frontend && npm ci && npm run dev          # http://localhost:5173（依赖按 package-lock.json 锁定）

# D. 一体化 Docker（v1.1.4：compose 不内置任何密钥，缺 .env 会直接报错退出）
python scripts\gen_keys.py --out .env          # 先在本机 Python 生成随机密钥
docker compose up -d --build                   # 前端 http://localhost:8080
docker compose --profile lab up -d dvwa        # 可选：真实靶场（本机无 Docker 时用内置离线靶场）
```

## 三、默认角色与最小演示路径

| 角色 | 账号（示例） | 能做什么 |
|---|---|---|
| admin | admin/admin123 | 建账号、兜底审批 |
| submitter | sub1/subpass1 | 注册目标、发起扫描 |
| approver | app1/apppass1 | 审批目标（双人审批的第二人）、**中危**攻击审批 |
| signer | sig1/sigpass1 | **高危**攻击审批、结论签署 |

路径：sub1 注册目标 → app1 批准 → sub1 扫描 → 低危函数由 Agent 自动放行执行
→ 中高危进审批单（app1/sig1 按风险级别处理）→ 结论 CONFIRMED → sig1 签署
→ 导出报告 / 证据页回放哈希链。

## 四、架构（依赖方向单向，契约唯一，组合根唯一）

```
interfaces/  CLI、Web(FastAPI) ──▶ application/  用例：ScanService / EvaluationService
                                          │  只依赖 contracts + models + 仓储
                                          ▼
                                   infrastructure/  仓储(SQL)、RequestsTransport
                                          │
                                          ▼
                                    db(SQLite) / evidence(JSONL 哈希链) / 加密·签名适配器

bootstrap.py（组合根）：唯一知道"用哪个具体实现"的地方；Container 只是属性门面
```

1. **分层单向**：`application/` 不 import 任何检测器、Agent、执行器、证据存储的具体实现，
   由 `tests/test_architecture.py` 用 AST 静态守卫（违反即测试失败）。
2. **SQL 只在一处**：`infrastructure/repositories.py`；`report/` 与 `web/routers/` 不写 SQL。
3. **装配只在一处**：`bootstrap.build_components()`；`Container` 不再逐个 `new` 组件
   （v0.2.0 曾是一行 300+ 字符的"上帝装配行"）。
4. **契约唯一**：模块间只依赖 `webvuln/contracts/` 的抽象与 `models/schemas.py` 的模型；
   "签什么"（待签载荷）也在契约层，避免应用层与证据层各写一份。
5. **出口收敛**：`requests` 只存在于 `infrastructure/transport.py`；未注册目标在发包前拦截。
6. **可插拔**：新增漏洞 = `detector/` 加检测器 + `attacker/attacks/` 加 `@register_attack` 函数
   （**并记得在 `attacks/__init__.py` 登记**），其余模块零改动；缺攻击函数时该候选**挂起**而不是崩扫描。

## 五、测试与指标

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

2026-12-20 实测（Python 3.13.12 / Windows）：`python -m pytest -q` →
**418 passed, 1 skipped, 0 failed**（42 个测试文件，419 用例；skipped 为 scipy 未安装时的可选交叉校验）。

本轮（v1.1.7，账号与登录界面）新增：

| 测试文件 | 覆盖内容 | 用例数 |
|---|---|---|
| `test_auth_accounts.py`（新） | 自助注册创建 submitter 并可登录、用户名/密码校验、重名 409、按 IP 限流 429 且不阻塞正常登录、`WEBVULN_ALLOW_REGISTRATION` 开关；用户列表仅 admin 且不泄露 `password_hash`/`token_version`；改角色/重置密码/删除后旧令牌立即 401；不能改/删自己、不能降级/删除最后管理员（分支 + 计数）、非管理员 403、未认证 401；管理员建号能力保留 | 16 |

上一轮（v1.1.6，按 A 组代码审核意见修订）新增：

| 测试文件 | 覆盖内容 | 用例数 |
|---|---|---|
| `test_audit_v116.py`（新） | 发现阶段不吞 `BudgetExceeded`、轮次上限编排层兜底且不重复计数、审批时预算用尽落 INCOMPLETE + 路由 409、范围外样本覆盖度单列、默认 50 上限下完整流水线不超发 | 9 |

再上一轮（v1.1.5，跨组对照冻结项）新增 / 扩充：

| 测试文件 | 覆盖内容 | 用例数 |
|---|---|---|
| `test_contract_v115.py`（新） | LLM 四条款（max_tokens=1024、截断判不合规不重试、默认 3 次尝试 2s→4s、剩余<30s 不重试当场中止、调用留痕）；模型失败中止当前样本记 INCOMPLETE（不降级规则 Agent）；`reject` 决策不攻击（v1.1.11 起对外 INCONCLUSIVE，见 CHANGES）；预算全阶段计入/按扫描隔离/审批暂停与人工耗时；范围开关与未知类型报错；四态映射、Wilson/McNemar（可选 scipy 交叉校验）、三次重复聚合、per_sample/by_category/CI；4 类新增攻击函数（白名单每类 ≥2）与直接行为测试 | 26 |
| `test_budget.py` / `test_budget_isolation.py` | 请求上限改为全阶段计入与每样本独立；被拦请求不计入已用数 | 调整 2 条 |
| `test_decision_cache.py` | 删除"降级规则 Agent"旧断言，改为 `DecisionIncompleteError`（model_failure / invalid_output / unexpected / no_function）且失败不缓存 | 调整 4 条 + 新增 2 条 |
| `test_evaluation.py` | 类型不匹配按 v3.0 样本级矩阵：不计 FP，列入 `unmatched_confirmed` | 调整 1 条 |
| `test_llm_provider.py` | 默认退避期望更新为 2.0s 起（3 次尝试） | 调整 2 条 |
| `test_state_machine.py` / `test_deser_probe.py` / `test_new_vuln_types.py` / `test_subpage_and_idor.py` / `test_conclusion_semantics.py` / `conftest.py` | 不测预算的夹具显式放宽请求上限（全量检测器单参数探测约 46 次请求），避免在验证前触发正式实验 50 次上限；50 次口径由 `test_budget.py` 与 `test_contract_v115.py` 专项覆盖 | 夹具调整 |

上一轮（v1.1.4）新增 / 扩充：

| 测试文件 | 覆盖内容 | 用例数 |
|---|---|---|
| `test_security_fixes.py`（新） | 安全审计 10 条：compose 默认密钥、302 不跟随、LLM Base URL 内网拦截与禁重定向、fail-closed 启动、ttl=0 禁缓存、Key 密文落库/旧明文迁移/仅 admin 可读、登录锁定与审计、JWT 吊销/角色查库/旧令牌兼容、health/CORS/docs、CGNAT/映射地址、v5→v6 迁移 | 41 |
| `test_llm_config.py` | 追加 Key 密文落库、无主密钥拒存、旧明文迁移、submitter 读 403 | 7 |
| `test_architecture.py` | 新增 `agent` 层越界守卫与 LLM 裸 `urlopen` 源码守卫 | 10 |
| `test_hash_chain.py` | 篡改检测改为改链上 `kind` 字段（容器默认已开启证据加密，载荷为密文） | 2 |
| `test_lab_end_to_end.py` | 报告断言改读 `EXPECTED`，不再写死 `TP=5` / `FN=0` | 3 |

其余测试文件（检测器判定、靶场语义、证据加密/签名、审批、预算、并发等）全部保持通过；
逐文件用例数可用 `python -m pytest --collect-only -q` 复算。

指标口径（全项目唯一一份，见 `webvuln/report/reporter.py`；v1.1.5 起按跨组对照规则 v3.0 §7）：
- **逐样本对外四态**：已确认（CONFIRMED）/ 未确认（NOT_CONFIRMED）/ 证据不足（INCONCLUSIVE）/ 未完成（INCOMPLETE）；
- **混淆矩阵由真值集逐样本计算**：阳性且已确认=TP；阳性且未确认/证据不足/未完成=FN；
  阴性且已确认=FP；阴性且未确认/证据不足/未完成=TN；
- 另报 F1、特异度、完成率、未完成数/率、证据不足数/率、四态计数、各比例指标的 Wilson 95% CI，
  以及按漏洞类别分组的描述性指标；证据不足与未完成不重复计入 TP/FP/TN/FN；
- **覆盖度单列（v1.1.6）**：范围开关（`WEBVULN_VULN_SCOPE`）之外的样本仍按上面的四态口径计入 FN/TN
  （口径不变），同时在 `metrics.COVERAGE` 里给出 `vuln_scope / in_scope / out_of_scope /
  out_of_scope_samples`，并另附 `metrics.IN_SCOPE_METRICS`（只看范围内的同套指标）。
  报告指标行在范围外样本数非 0 时追加"范围外=N"，避免"类型没检测过"被读成"漏报"；
- **FN/TN/精确率/召回率/F1/特异度/完成率来自真值集评测**——跑过 `lab-eval`/`truth-eval` 就有真实数字，
  没跑过就保持 `null`（未度量），绝不用 0 冒充；`per_sample` 随评测结果写入 `evaluation_runs.metrics_json`；
- `EvaluationService.evaluate_repeats()` 对 3 次重复逐样本取众数（平票取保守序
  INCOMPLETE > INCONCLUSIVE > NOT_CONFIRMED > CONFIRMED），`compare()` 给出配对 McNemar 精确检验。

## 六、目录

```
brief/      需求契约（F1–F10、范围/反例、验收项↔测试对照）
design/     规约（contracts / data-model / behavior）+ ADR-0001…0012（含前置调研）
eval/       判定标准、真值集说明、真实运行证据（含 2026-12-08 靶场实测）
release/    发布与回滚（git tag 流程、证据恢复验证、rollback.py 演练）
review/     互评、变更记录、签署
webvuln/
  contracts/      8+ 个抽象契约（谁可以依赖谁的唯一来源）
  models/         跨层 pydantic 模型
  application/    用例编排：ScanService（四段闭环）、EvaluationService（真值集）
  infrastructure/ 仓储（唯一写 SQL 的地方）、HTTP 传输适配器
  detector/       13 类检测器（注入/文件/越权/配置/服务端/认证/模板）
  attacker/       白名单攻击函数库 + 执行器
  agent/          规则 Agent / LLM Agent / 决策缓存
  authz/          授权注册、双人审批、唯一网络出口
  evidence/       哈希链存储、AES-GCM 加密、Ed25519 签名、密钥生成
  report/         报告与指标（唯一口径）
  lab/            离线靶场（源码级真值；双身份 + 子页面洞，不依赖 Docker）
  sim/            离线模拟演示（MockTransport）
  web/            FastAPI 路由
  bootstrap.py    组合根
  container.py    门面（属性名与 v0.2.0 兼容）
frontend/   Vue3 界面（含 Stats 统计页：零依赖内联 SVG 图表；package-lock.json 锁定依赖）
tests/      pytest（40 文件 394 用例，2026-12-19 实测：393 passed / 1 skipped）
scripts/    verify.cmd / verify.ps1 / apply-upgrade.* / rollback.py / gen_keys.py
```

## 七、已知边界（诚实声明）

1. **LLM Agent 未接真实模型 API**：`LLMAgent` 与 `DecisionLLM` 协议已就绪，测试用不触网的 `ScriptedLLM`；
   配 `WEBVULN_LLM_API_KEY` + `WEBVULN_AGENT_MODE=llm` 即可切真实模型（配错会显式报错，不静默降级）。
2. **真值集是本项目内置的离线靶场**，不是 DVWA：`docker-compose` 里的 DVWA 配置保留但未验证
   （本机无 Docker）。靶场真值由 `lab/target.py` 源码给出，换 DVWA 需重新填 `eval/truth-set.md` 真值表。
3. **检测器 13 类**（SQLi/XSS/LFI/IDOR/配置暴露 + SSRF/命令注入/XXE/CORS/JWT/开放重定向/SSTI/反序列化），
   均为"验证存在性"的最小动作，不做利用。
   **越权（IDOR）的"已确认"需要目标注册两套身份**：只有单身份时，凡是"换 id 内容就变"的端点
   都只能给「疑似」——缺少"读到了别人的对象"这一步，不能写成"已复现"。
4. **前端依赖已锁定，产物不入库**：`package-lock.json`（lockfileVersion 3，80 个依赖、
   全部带 integrity 校验）随仓库提交，`npm ci` 可复现同一套版本（vue 3.5.47 / vite 5.4.21）；
   `node_modules` 与 `dist` 在 `.gitignore` 中，不入库。
   本轮实测：`npm ci` 装 33 个包、`node_modules` 40 MB，`vite build`（vite 5.4.21 / Node v22.23.4）
   39 模块、601 ms，产出 JS 123.16 kB（gzip 48.01 kB）、CSS 4.05 kB、index.html 0.27 kB。
   升级依赖时用 `npm update` 并一并提交新的 lock。
5. **演示密钥**：`lab-eval --with-crypto` 会把生成的演示密钥写到输出目录（`demo-keys.json`），
   仅用于本地复现，禁止用于任何真实环境。
6. **安全基线（v1.1.4）**：
   - Web 入口必须配置四类密钥（JWT 密钥 / 证据主密钥 / Ed25519 私钥+公钥），缺任一项拒绝启动；
     本地或 Docker 用 `python scripts/gen_keys.py --out .env` 生成（`.env` 不提交）；
   - LLM 的 API Key 以 AES-256-GCM 密文存库（旧明文行在装配期加密迁移并清空明文列），
     且 `/api/llm-config` 读写与连通测试仅 `admin` 可用；历史明文行的旧字节可能残留在
     SQLite 空闲页，既有生产库迁移后建议执行一次 `VACUUM`；
   - LLM Base URL 必须为 `https://` 且解析结果全部是公网地址，禁止跟随 3xx、关闭环境代理；
     出站 HTTP 传输同样不跟随重定向（302 跳转目标必须重新经过出口层校验）；
   - 登录连续失败 5 次锁定 15 分钟（`WEBVULN_LOGIN_MAX_FAILURES` / `WEBVULN_LOGIN_LOCKOUT_SECONDS`
     可调），每次尝试（成功/失败）写入 `login_attempts` 审计；
   - 令牌可吊销：改密、改角色（`UserService.set_role`）或删除用户后旧令牌立即 401；
     角色每次请求以数据库为准；升级前签发的旧令牌（无 `ver` 字段）仍兼容，直到被吊销或过期；
   - `/api/health` 仅返回 `{"status":"ok"}`，完整运行状态在仅 admin 可读的 `/api/health/details`；
     默认不启用跨域（`WEBVULN_CORS_ORIGINS` 显式白名单），`/docs` 与 `/openapi.json` 默认关闭
     （`WEBVULN_WEB_DOCS=1` 开启）；内网判定包含 CGNAT `100.64.0.0/10` 与 IPv4-mapped IPv6。
7. **账号与登录界面（v1.1.7）**：
   - 前端 `/login` 登录页：空值校验、回车提交、密码显隐、提交中禁用；401 显示"用户名或密码错误"
     （不再被请求封装统一改写成"登录已过期"）；429 按后端提示解析秒数做倒计时并禁用按钮；
     `?expired=1` / `?reset=1` / `?registered=1` 分别提示登录过期、密码已重置、注册成功；
   - `/register` 自助注册页：校验规则与服务端一致（非空、≤32 字符、不含空白/控制字符/斜杠、
     密码 ≥6 位、两次一致）；成功后回登录页并预填用户名；`POST /api/auth/register` 固定创建
     「提交人」角色，复用登录守卫按 IP 限流（15 分钟窗口 5 次尝试，成功也计入，第 6 次起 429，
     哨兵用户名 `__register__:<ip>` 写入 `login_attempts`），重名 409；
     设 `WEBVULN_ALLOW_REGISTRATION=0` 可关闭自助注册（默认开放，接口返回 403）；
   - `/users` 用户管理页仅管理员可见（导航按角色显示 + 路由守卫 + 后端 `require_role(admin)`）：
     列表、新建、改角色、重置密码、删除；服务端保护：不能改/删自己、不能降级/删除最后一名管理员；
     改角色/重置密码/删除后 `token_version` 自增，该用户旧令牌立即 401。项目无邮件服务，
     忘记密码只能由管理员重置（不提供自助改密）；
   - 会话保持 localStorage 存储：顶部显示"用户名（角色）"，退出需确认；按 JWT `exp` 在过期前
     5 分钟显示提醒横幅，到点自动清会话回登录页并提示"登录已过期"；令牌在本地已过期时
     路由守卫直接按未登录处理；启用跨域白名单时 `allow_methods` 已包含 `PATCH`/`DELETE`。
8. **跨组对照实验口径（v1.1.5，回执 v3.1 / 规则 v3.0）**：
   - 每样本预算 50 次 HTTP（**发现/检测/验证全阶段出站请求均计入**，被拦在出口的请求不计数）/
     10 次决策（LLM 模式按实际模型调用计、缓存命中不计；规则模式一轮决策计 1 次）/
     300 秒墙钟（等待人工审批时暂停，恢复时把暂停时长补回截止时刻，人工耗时单列
     `approval_wait_seconds` 与 `manual_wait_seconds`）/ 并发 2（全局）；
   - 任一上限达到即停止该样本（`stopped_budget`）；模型侧失败（服务不可用/额度不足/输出不合规/
     剩余时间不足/白名单缺函数）中止当前样本（`incomplete`），当前候选结论落 `INCOMPLETE`，
     **不降级规则 Agent 计入主对照**；每次模型调用（含失败尝试）与缓存命中写 `llm_call` 证据；
   - LLM 四条款默认值：超时 30s；最多 3 次尝试（`WEBVULN_LLM_MAX_RETRIES=2`，首次等待 2s，
     之后 4s，`WEBVULN_LLM_RETRY_BACKOFF=2`）；`max_tokens=1024`（`finish_reason=length` 按截断判
     不合规输出，不重试）；剩余墙钟不足 30s 不发起重试，当场中止并记未完成
     （`WEBVULN_LLM_MIN_RETRY_REMAINING=30`）；
   - 范围开关 `WEBVULN_VULN_SCOPE`：默认空=全量检测器；正式实验设 `sqli,lfi,idor,config`，
     范围外检测器不执行、不耗预算；未知类型在装配期直接报错（避免拼写错误静默变全量）；
     报告与 `scan_start` 证据均打印生效范围；
   - 四类（sqli/lfi/idor/config）白名单每类至少 2 个攻击函数（`sqli_boolean_probe` +
     `sqli_error_probe`、`lfi_traversal_probe` + `lfi_sensitive_file_probe`、`idor_read_probe` +
     `idor_access_probe`、`config_exposure_probe` + `config_directory_listing_probe`），
     另有决策级 `reject`（不验证、不耗攻击请求；v1.1.11 起结论落 INCONCLUSIVE/证据不足、
     对外 INCONCLUSIVE，报告单列 `agent_reject`；签署仅限 CONFIRMED/REJECTED 且该候选有
     攻击执行证据，无证据 400，见 `ADR-0015`）；
   - 证据包离线独立校验（v1.1.11 / CR-02）：`python -m webvuln.cli evidence export --scan <id> --out <dir|zip>`
     导出 7 条目自包含包（records 保持密文），`python -m webvuln.verify_bundle <path>` 仅依赖
     标准库 + cryptography 离线核对（固定 JSON、退出码 0/1、五类篡改可区分错误码，见 `ADR-0014`）；
   - 交接与续跑（v1.1.12 / v1.1.13，见 `ADR-0016`、`ADR-0017`）：
     `python -m webvuln.cli handoff --seal [--out <dir|zip>]` 把审批人离线堆积固化为链内
     `kind=handoff` 记录并可导出独立交接包（`backlog.json` 明文 + 密文 `records.jsonl` +
     交接级 Ed25519 锚点，`python -m webvuln.verify_bundle <path>` 离线校验）；
     `python -m webvuln.cli resume --scan <id> --user <u>` 或 `POST /api/scans/{id}/resume`
     新建续跑子扫描（`parent_scan_id`）：旧扫描与证据不变、已执行攻击不重发、已批准决策沿用原审批、
     待审批项仍由审批人处理（只交接不代批）；预算状态（含审批暂停）落 `budget_state` 表，重启自动校准；
     v1.1.14（`ADR-0018`）把清单 `accounts[].owns_resources` 透传为 IDOR 对象编号线索并新增
     对象内容差分判据 `object_diff_verdict`，修复同模板不同对象体量接近导致的越权漏报；
   - 离线靶场 `lab-eval` 是"5 类漏洞 × 5 参数"的回归基准（实测约 214 次 HTTP），
     在 `lab/runner.py` 中显式把请求上限放宽到 400，不适用正式样本的 50 次口径；
     正式口径的强制由 `test_budget.py`、`test_contract_v115.py` 与 `WEBVULN_VULN_SCOPE` 专项演示。

## 八、安全与合规

仅用于**已获得书面授权**的目标。平台内置三重约束：目标注册须双人审批、出站请求唯一出口校验、内网/保留地址默认拦截（本地靶场须显式声明并经审批）。
v1.1.4 起补充：默认部署不再内置任何密钥（fail-closed），证据加密与结论签名必须显式配置；
LLM 配置与运行状态仅管理员可读；登录失败有锁定与审计；令牌支持服务端吊销。
越权使用造成的一切后果由使用者承担。

## License

MIT

