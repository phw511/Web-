# 基于 AI Agent 授权的 Web 漏洞自动检测与复核平台

> 对**已授权目标**自动检测 Web 漏洞 → AI Agent 从白名单攻击函数库中挑选"验证型模拟攻击"完成复核 → 人工签署形成可追溯、可追责的结论。
> 课程项目 · Python 3.10+ · 版本 **1.1.1**

| 项 | 现状（2026-12-10 实测） |
|---|---|
| 自动化测试 | **232 passed / 1 skipped，34 个文件** |
| 真值集指标 | 离线靶场 TP=5 / FP=0 / **FN=0** / TN=10（15 条真值），精确率 100%、召回率 100%（IDOR 走双身份对照确认） |
| 离线闭环演示 | `sim-demo` 跑通：candidates=2、auto_executed=2、status=finished |
| 证据保护 | AES-256-GCM 信封加密（32/32 条密文）+ Ed25519 结论签名（5 条验签通过） |
| 结论语义 | 已确认/疑似/证据不足/待定四分；TP/FP 仅由真值集评测给出（无评测即未度量） |
| 回滚演练 | `scripts/rollback.py drill` 一条命令跑完：快照→篡改→恢复→校验全通过 |
| AI Agent | 规则 Agent 为默认；LLM Agent 可插拔（离线 `ScriptedLLM`，**未接真实模型 API**） |

---

## 一、快速开始（Windows，本机实测命令）

```powershell
cd D:\Web--main-v1.0.0

# 1) 建虚拟环境（若本机 python 不在 PATH，可用任意 3.10+ 解释器创建）
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# 2) 语法检查 + 全量测试
.\.venv\Scripts\python.exe -m compileall -q webvuln tests
.\.venv\Scripts\python.exe -m pytest -q          # 期望：164 passed

# 3) 离线靶场一键评测（不联网、不需要 Docker，产出真值指标）
.\.venv\Scripts\python.exe -m webvuln.cli lab-eval --out .\lab_out --with-crypto

# 4) 离线闭环演示（不触网，产出可视化报告 + 证据链）
.\.venv\Scripts\python.exe -m webvuln.cli sim-demo --out .\sim_out

# 5) 回滚演练（快照→篡改→恢复→校验）
.\.venv\Scripts\python.exe scripts\rollback.py drill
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

# B. Web（FastAPI，API 文档在 /docs）
#    注意：必须先设 JWT 密钥，否则服务会拒绝启动（v1.0.1 起强制）
$env:WEBVULN_JWT_SECRET = -join ((48..57)+(97..102) | Get-Random -Count 64 | % {[char]$_})
python -m webvuln.cli serve                    # http://localhost:8000

# C. 前端（Vue3 + Vite，代理 /api → :8000）
cd frontend && npm ci && npm run dev          # http://localhost:5173（依赖按 package-lock.json 锁定）

# D. 一体化 Docker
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

| 测试文件 | 覆盖内容 | 用例数 |
|---|---|---|
| `test_api_roles.py` | 登录、双人审批、扫描→报告→签署全流程、角色门禁 | 2 |
| `test_approval_execution.py` | 中危"批准后执行"路径、审批留痕、重复审批、越权放行 | 4 |
| `test_architecture.py` | 分层依赖方向、报告/路由不写 SQL、组合根唯一 | 8 |
| `test_budget.py` | 预算四项强制执行（时长/轮次/请求数/并发） | 4 |
| `test_conclusion_signing.py` | Ed25519 签名/验签、载荷篡改、manifest 验签、INCONCLUSIVE 不可签 | 7 |
| `test_detector_judgment.py` | 检测器判定自测：已知安全不误报、已知漏洞必命中 | 7 |
| `test_egress.py` | 未注册零发包、越范围拦截、SSRF、自审拦截 | 4 |
| `test_evaluation.py` | TP/FP/FN/TN 口径、"未度量"边界、报告读回 | 7 |
| `test_evidence_manifest.py` | 运行身份 app_version、manifest 逐条索引、篡改检测 | 4 |
| `test_evidence_protection.py` | 明文不落盘、错密钥/篡改密文必失败、加密不影响哈希链 | 7 |
| `test_hash_chain.py` | 哈希链追加与篡改检测 | 2 |
| `test_lab_end_to_end.py` | 靶场→扫描→评测→报告全链路，指标与真值一致 | 3 |
| `test_llm_agent.py` | LLM 只能选白名单函数、非法 JSON 拒绝、无函数不调用 | 5 |
| `test_migrations.py` | v0.2.0 旧库非破坏性升级、迁移幂等 | 2 |
| `test_rule_agent.py` | 规则决策、无匹配函数、元数据降级防线 | 3 |
| `test_state_machine.py` | 端到端状态机、负样本、签署与不可签署 | 4 |
| **合计** | | **73** |

指标口径（全项目唯一一份，见 `webvuln/report/reporter.py`）：
TP=CONFIRMED、FP=REJECTED、INCONCLUSIVE 单列、PENDING=有候选无结论；
**FN/TN/精确率/召回率来自真值集评测**——跑过 `lab-eval`/`truth-eval` 就有真实数字，
没跑过就保持 `null`（未度量），绝不用 0 冒充。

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
tests/      pytest（34 文件 232 用例）
scripts/    verify.cmd / verify.ps1 / apply-upgrade.* / rollback.py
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

## 八、安全与合规

仅用于**已获得书面授权**的目标。平台内置三重约束：目标注册须双人审批、出站请求唯一出口校验、内网/保留地址默认拦截（本地靶场须显式声明并经审批）。
越权使用造成的一切后果由使用者承担。

## License

MIT
