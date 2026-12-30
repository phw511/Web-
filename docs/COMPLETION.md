# 六项交付完成情况对照

> 对应课程"完成情况"勾选项（共 6 项）。本表只写**仓库里真实存在**的文件与**实测**结果。
> 最后核对时间：2026-12-30　版本：**1.1.14**

## 总览

| # | 勾选项 | 状态 | 主要落点 |
|---|---|---|---|
| 1 | 需求 | 完成 | `brief/requirements.md` |
| 2 | 规约 | 完成 | `design/spec/contracts.md`、`data-model.md`、`behavior.md` |
| 3 | ADR（含前置调研） | 完成 | `design/adr/ADR-0001…0018` |
| 4 | 项目级 Harness | 完成 | `AGENTS.md`、`CONTRIBUTING.md`、`docs/conventions/*`、`tests/test_architecture.py` |
| 5 | Global / Plan / Tasks | 完成 | `global.md`、`plan.md`、`tasks/T-01…T-12` |
| 6 | 可执行/验证的部分代码 + 评测证据 | 完成 | `webvuln/`、`tests/`（493 passed）、`eval/evidence-1.0.2.md`、本文 §8 |

## 1. 需求

| 内容 | 位置 |
|---|---|
| 功能需求 F1–F11（含验收口径） | `brief/requirements.md` §2 |
| 范围与反例（做什么 / 不做什么） | `brief/requirements.md` §3 |
| 验收项 ↔ 测试用例对照矩阵 | `brief/requirements.md` §5 |
| 授权分级（低/中/高危放行方式） | `brief/requirements.md` §4、`design/spec/behavior.md` §3 |

## 2. 规约

| 内容 | 位置 |
|---|---|
| 抽象契约与依赖方向（谁可以 import 谁） | `design/spec/contracts.md` |
| 数据库 11 张表 + 领域模型字段 + 证据 kind 枚举 | `design/spec/data-model.md` |
| 四段闭环、结论状态机、预算四项强制点、异常语义 | `design/spec/behavior.md` |
| 分层（application / infrastructure / lab）与组合根 | `design/spec/contracts.md` §2、`docs/conventions/code-style.md` §1 |

## 3. ADR（含前置调研）

| 编号 | 决策 | 是否含调研 |
|---|---|---|
| ADR-0001 | 技术栈：Python + FastAPI + Vue3 + SQLite + 标准库 JWT | ✅ 框架/存储/鉴权三组备选对比 |
| ADR-0002 | 授权层作为唯一网络出口 | ✅ |
| ADR-0003 | 目标注册双人审批 + SSRF 拦截 | ✅ |
| ADR-0004 | 证据 append-only + SHA-256 哈希链 | ✅ 三种防篡改方案对比 |
| ADR-0005 | 规则 Agent 先行、LLM 可插拔 | ✅ 模型选型与降级调研 |
| ADR-0006 | 离线模拟只替换 Transport | ✅ |
| ADR-0007 | 预算四项各自的强制点选择 | ✅ 三类方案对比 |
| ADR-0008 | manifest 逐条索引 + 真值集与 FN 口径 | ✅ 靶场选型调研 |
| ADR-0009 | 分层重构：application / infrastructure / 组合根 | ✅ 三种分层方案对比 |
| ADR-0010 | 用内置离线靶场替代 DVWA 作为真值来源 | ✅ 四种真值来源对比 |

## 4. 项目级 Harness

| 内容 | 位置 |
|---|---|
| AI 操作约定（可改/不可改、验证门槛、禁止事项） | `AGENTS.md` |
| 开发规范（分支、提交、评审、测试门槛） | `CONTRIBUTING.md` |
| 代码规范（分层、命名、异常、契约变更） | `docs/conventions/code-style.md` |
| 日志规范（谁记、记什么、级别、脱敏） | `docs/conventions/logging.md` |
| 观测性约定（三问：在哪记/记什么/怎么查 + manifest 口径） | `docs/conventions/observability.md` |
| **可执行的架构守卫**（分层越界即测试失败） | `tests/test_architecture.py` |

## 5. Global / Plan / Tasks

| 内容 | 位置 |
|---|---|
| 项目级目标、边界、成功判据 | `global.md` |
| 初期计划 M1–M7 + 实际完成情况 | `plan.md` |
| 任务分解规范与 12 个任务卡（含验收与关联测试） | `tasks/README.md`、`tasks/T-01…T-12` |

## 6. 可执行代码 + 评测证据

**代码**：`webvuln/`（CLI / Web / API 三入口 + 离线靶场）、`frontend/`、`tests/`、`scripts/`

**真实运行结果（2026-12-08，Windows + Python 3.13.12）**：

```
$ python -m pytest -q
164 passed, 2 warnings in 36.78s

$ python -m webvuln.cli lab-eval --out ./lab_out --with-crypto
TP=5 FP=0 FN=0 TN=10  PRECISION=1.0 RECALL=1.0  expected_match=true
evidence_verified=true  records=32  encrypted=32  signatures_valid=true

$ python -m webvuln.cli sim-demo --out ./sim_out
candidates 2 / auto_executed 2 / pending_approval 0 / suspended 0 / status finished

$ python scripts/rollback.py drill
演练通过：快照可恢复、篡改可发现、恢复后可校验。
```

- 详细证据与复现步骤：`eval/evidence-1.0.2.md`（v1.0.2）、`eval/evidence-1.0.1.md`（v1.0.1）、`eval/evidence-2026-12-08.md`（v1.0.0）
- 第一轮缺陷审计（v1.0.0 → v1.0.1）：`docs/AUDIT-2026-12-08.md`
- 第二轮缺陷审计（v1.0.1 → v1.0.2）：`docs/AUDIT-round2-2026-12-08.md`
- 第三轮能力扩展（v1.0.2 → v1.1.0）：`design/adr/ADR-0013-scan-capability-expansion.md`
- 判定标准与真值集口径：`eval/truth-set.md`、`eval/truth-set-lab.json`
- 两条告警均为第三方弃用提示（opentelemetry / starlette testclient），非本项目代码问题

## 7. 尚未完成 / 未验证（如实标注，不勾选）

| 项 | 原因 | 归属 |
|---|---|---|
| 前端 `npm run build` 未执行 | 本机未安装 node 依赖；Vue 改动按现有风格编写但未经编译 | 交付环境 |
| DVWA 真实靶场未验证 | 本机无 Docker；真值改用内置离线靶场（ADR-0010） | 计划 M2（可选） |
| 真实 LLM 未接入 | 无 API key；按设计只保留可插拔骨架 + 离线 `ScriptedLLM` | 计划 M3b（可选） |
| Docker 镜像未构建 | 本机无 Docker，`Dockerfile.*` 与 compose 未实跑 | 交付环境 |
| 8 类新漏洞的真实检出率 | 新类型的靶场只覆盖"服务端真解析"的通用场景，未建独立真值条目；P/R 不可外推 | 计划 M2（DVWA 复评） |
| 动态页面上的 SQLi 布尔盲注 | 沿用严格重放口径（ADR-0013 决定保持），带时间戳/CSRF token 的页面继续漏报 | 设计取舍 |
| 高危攻击函数 | 白名单内暂无 high 风险函数，`signer` 放行分支只有单测覆盖 | 后续扩展 |
| 组间证据挑战记录 | 组织项，未执行 | 计划第 7 章 |
| 真实站点上的 FP 率 | 靶场已语义化（真 SQL / 真模板 / 真路径），但靶场与检测器仍是同一作者所写；负样本 10 条中 7 条是同一页面的惰性参数，样本量撑不起"真实 FP 率"的结论。需在 DVWA 或真实目标上复评 | 计划 M2 |
| 动态页面上的 SQLi 布尔盲注 | 判定要求"重放逐字节相同"，带时间戳/CSRF token 的页面会被判为不可判定，一律不报。这是为消灭误报而明确接受的漏报 | 设计取舍（ADR-0012） |
| 锚点残余风险 | 锚点已外置并签名，伪造需私钥；但"同时拿到证据目录写权限 + 签名私钥"的攻击者仍可重写全部历史。彻底方案是外部时间戳服务，与离线约束冲突 | 后续扩展（ADR-0012） |

> 与 0.2.0 的差别：原先"靶场真值集 / 证据加密 / 签署签名 / 前端图表 / 回滚自动化"
> 五项未完成项**已全部落地并有测试**，未完成项只剩"需要外部环境"的四项。
>
> **与 v1.0.0 的差别**：v1.0.0 交付后复核出 6 个代码级缺陷（并发丢数据、证据链断裂、
> 默认密钥可伪造管理员、路径越权、SSRF TOCTOU、检测器误报），已全部在 v1.0.1 修复
> 并有回归测试。它们不属于本表"环境缺失"这一类——本机就能复现。详见
> `docs/AUDIT-2026-12-08.md`。
>
> **与 v1.0.1 的差别**：第二轮复核出 4 类缺陷，其中 1 类会**直接产出错误结论**
> （`config_probe` 把 `"="` 当敏感文件特征，任何 200 的 HTML 页面都被判"已复现"）。
> 另修了判定口径三处不一致、靶场循环论证、锚点与链同库。这些同样不属于"环境缺失"。
> 详见 `docs/AUDIT-round2-2026-12-08.md`。

## 8. v1.1.11（CR-2026-002）落地记录与干净环境复现（2026-12-23，Windows 11 + Python 3.10.10）

### 8.1 CR-01 reject 语义与签署门槛

- reject（不验证）结论落 `INCONCLUSIVE`（`decided_by=agent:<source>-reject`，对外 INCONCLUSIVE），
  不执行攻击、不耗攻击请求，报告/返回单列 `agent_reject`；
- 签署门槛：仅 CONFIRMED/REJECTED **且**该候选存在攻击执行证据（`attack_runs`）才可签，
  否则 `POST /api/conclusions/{id}/sign` → 400；前端按 `has_attack_evidence` 隐藏按钮；
- **口径说明**：四态分布变化（REJECTED 计数归零、INCONCLUSIVE 上升）源于语义修正，
  不是检出能力变化——REJECTED 与 INCONCLUSIVE 对外都不是 CONFIRMED，TP/FP/FN/TN 与
  完成率均不变（见 `ADR-0015`）。

### 8.2 CR-02 证据包离线校验：干净环境三步复现（按包内 README.txt）

环境：新建空目录 `tmp_cleanroom_v1111\`，复制单文件校验器 `webvuln\verify_bundle.py`；
`python -m venv .venv` + `pip install cryptography`（pip list：仅 `cryptography 51.0.1` /
`cffi` / `pycparser` / `typing_extensions` 等传递依赖，无 fastapi/requests/pydantic/数据库驱动），
**无 WEBVULN_* 环境变量、无 SQLite、无签名私钥**。

```text
# 第 1 步：平台侧导出（真实活库 data\app.db + 真实 .env 密钥）
$ python -m webvuln.cli evidence export --scan scan-dabefc0f57bb --out evidence-bundles\PRAC-003-scan-dabefc0f57bb
  scan_id = scan-dabefc0f57bb   kind = dir   record_count = 8   encrypted_records = 8
  first_hash = 40595309d39951189ec390378d8c20cdabad9e931539d61af2588225b264a424
  head_hash  = 667f69c7d666876ebb6214dcd2ffdae8249ad52b8c883ba17f94ebaf0c2c408c
  records_root = 3e978a6c6ff2d90fa3356198cf62eb7d0a501fab4c75bbeab034e7de9ef4cca9
  anchor_signature_key_id = signing-v1   files = 7 条（records.jsonl / evidence.anchor.json / public_key.b64 /
  manifest.json / evaluation-ref.json / SHA256SUMS / README.txt）

# 第 2 步：干净目录 + 仅装 cryptography 的 venv，按 README 运行（cwd=tmp_cleanroom_v1111，无 PYTHONPATH）
$ .venv\Scripts\python.exe verify_bundle.py evidence-bundles\PRAC-003-scan-dabefc0f57bb
{
  "valid": true,
  "head_hash": "667f69c7d666876ebb6214dcd2ffdae8249ad52b8c883ba17f94ebaf0c2c408c",
  "record_count": 8,
  "anchor_ok": true,
  "anchor_signature_ok": true,
  "errors": []
}
EXIT=0

# 第 3 步：SHA256SUMS 核对（PowerShell Get-FileHash，6/6 OK）
OK  e4a5d63ffb73  records.jsonl        OK  5865039a1b03  evidence.anchor.json
OK  6f790d58acb1  public_key.b64       OK  a7388b2bb538  manifest.json
OK  ad9c0ac7f7bd  evaluation-ref.json  OK  eb0018a180e1  README.txt
```

- 密文边界：`records.jsonl` 的 8 条记录 `payload={}` 且均带 `payload_ciphertext`
  （保持密文，主密钥与私钥不入包）——第三方可验证完整性/顺序/未截断/未替换/锚点签名，
  内容语义不可读；语义复核需回平台以主密钥解密后进行。
- 五类篡改与错误码（`tests/test_evidence_bundle.py`，篡改后均重算 SHA256SUMS）：改 payload →
  `RECORD_HASH_MISMATCH`；尾部截断 → `ANCHOR_COUNT_MISMATCH`；同长度替换 → `ANCHOR_RECORDS_ROOT_MISMATCH`；
  替换锚点 → `ANCHOR_SCAN_MISMATCH`；换私钥重签锚点 → `ANCHOR_SIGNATURE_INVALID`；均退出码 1。
- 已知边界（如实记录）：尚未实现可信公钥指纹固定的 `--expect-key`；随包公钥的可信根依赖
  封存时与平台公布值一致（见 `ADR-0014` §2/§4）。

### 8.3 验收实测（V1–V4）

```text
$ python -m pytest -q
493 passed, 1 skipped, 1 warning in 52.20s          # 基线 v1.1.10 为 479 passed
$ python -m pytest tests/test_reject_and_signing.py -q   → 4 passed
$ python -m pytest tests/test_evidence_bundle.py -q      → 8 passed
$ python -m webvuln.cli lab-eval --out <new-dir> --with-crypto
expected_match=true  TP=5 FP=0 FN=0 TN=10  evidence_records=33  encrypted=33
signatures_valid=true  evidence_verified=true
```

## 9. v1.1.12：审批人离线堆积的链内交接 + 扫描视图持久化（2026-12-23，Windows 11 + Python 3.13.14）

> 设计依据见 `design/adr/ADR-0016-offline-approver-handoff-and-scan-view.md`。
> 本轮只做"交接不代批"：审批人离线时堆积项固化为链内证据，下一轮 AI Agent 依据
> 上轮证据链续跑，绝不代替 `approver`/`signer` 批准或否决。

### 9.1 改动摘要

| 缺口 | 处理 |
|---|---|
| 堆积无法跨轮续跑 | 新增 `HandoffService`，把待审批目标/批次与中高危决策写成链内 `kind=handoff` 记录（保留 `scan_id=handoff-backlog`），带 `required_role`、`evidence_anchor`、`chain_head_hash`、`handoff_digest` 与 `resume_policy`；按 digest 幂等，不重复追加 |
| 续跑入口 | `GET /api/approvals/backlog`（只读清单）、`POST /api/approvals/handoff`（幂等固化）、`python -m webvuln.cli handoff [--seal]` |
| 交错记录导致 `verify_scan()` 误判 | `FileEvidenceStore.verify_scan()` 改为以全局链顺序为唯一真身，逐条核对位置与 `prev_hash`，允许 `handoff-backlog` 夹在单扫描记录之间 |
| 前端静态快照 | `/scans/:scanId` 持久化扫描视图，筛选/排序落 URL query；新增「最近扫描」列表、库内状态和证据链校验提示、5 秒轮询与窗口聚焦刷新；新增「本轮待审批堆积与交接清单」卡片与写入交接证据按钮（审批页/证据页同步展示） |

### 9.2 实测输出（命令与结果）

```text
$ python -m pytest -q
501 passed, 1 skipped, 1 warning in 122.34s (0:02:02)
# 基线 v1.1.11 为 493 passed, 1 skipped；新增 8 条交接/续跑/防代批/防篡改/交错子链用例

$ python -m pytest tests/test_handoff_and_resume.py -q
8 passed, 1 warning in 4.77s

$ python -m webvuln.cli sim-demo --out <tmp>
# 离线闭环演示 exit=0，产出 report.html / report.txt / report.md / report.json

$ cd frontend && npm ci --no-audit --no-fund && npm run build
vite v5.4.21 building for production...
✓ 43 modules transformed.
✓ built in 2.10s
```

### 9.3 明确边界（未做）

- 未在审批人离线时自动批准或否决任何目标/批次/攻击决策（由 `global.md` §2 与 ADR-0016 锁定）；
- 未改动目标注册/分级放行的角色判定与预算语义；
- 未引入前端新依赖或第三方运行期依赖；
- `handoff` 记录载荷与既有证据链一致受加密保护，语义复核仍需回到平台以主密钥解密。
## 10. v1.1.13：四类未完成工作续跑 + 独立交接包 + 预算状态持久化（2026-12-24，Windows 11 + Python 3.13.12）

> 设计依据见 `design/adr/ADR-0017-resume-handoff-bundle-and-budget-persistence.md`。
> 本轮仍坚持「只交接不代批」：续跑只新建子扫描处理剩余候选与已批准未执行的决策，
> 不代替 `approver`/`signer` 审批任何待审批项。

### 10.1 改动摘要

| 缺口 | 处理 |
|---|---|
| 交接清单只覆盖待审批目标/决策 | `HandoffService.snapshot()` 扩为四类：`pending_targets`、`pending_decisions`、`interrupted_scans`（`stopped_budget/incomplete/failed` 的叶子扫描，含候选进度与证据锚点）、`approved_unexecuted`（已批准但无 `attack_runs` 的叶子扫描决策）；每条带结构化 `next_action{action,role,http,cli,web}`；`pending_count` 为四类之和，`handoff_digest` 对四类取摘要 |
| 中断扫描/已批未执行无法续跑 | `ScanService.resume_scan()` 新建子扫描（`parent_scan_id`，迁移 v10），按候选签名 `vuln_type|endpoint|parameter` 遍历祖先链对账：已执行→跳过不重发，已批准→沿用原审批人与原理由执行（`inherited_from` 标注），待审批/已否决/已有结论→跳过不复制审批单，其余正常处理；写 `resume_plan` 证据；同父只允许续跑一次；旧扫描行与旧证据不变。入口：`POST /api/scans/{scan_id}/resume`（201，submitter/admin，重复/非中断 400）、CLI `resume --scan <id> --user <u>`、前端「续跑」按钮 |
| 离线方无主密钥读不了加密的 `handoff` 记录 | 新增独立交接包（`webvuln/evidence/handoff_bundle.py`）：7 文件（`records.jsonl` 密文原样、`backlog.json` 明文快照、交接级 Ed25519 锚点同时签 `records_root` 与 `backlog_sha256`、公钥、manifest、SHA256SUMS、README）；`handoff --out <dir|zip>` 导出；`verify_bundle.py` 按 `bundle_type=handoff` 分支校验，`backlog.json` 缺失报 `BUNDLE_INCOMPLETE`、摘要不符报 `BACKLOG_HASH_MISMATCH`；单扫描包字段与口径不变 |
| 进程重启后预算计数与暂停状态归零 | 迁移 v10 新增 `budget_state` 表；`BudgetGuard(settings, store=...)` 在每次状态变更后 UPSERT；重启时从库恢复轮次/请求/活跃耗时/暂停态（暂停中停机不计活跃耗时；未暂停停机计入，失败安全宁早停不超发）；`Container` 经 `build_budget` 注入 `BudgetStateRepository` |

### 10.2 实测输出（命令与结果）

```text
$ python -m pytest -q
514 passed, 1 skipped, 1 warning in 114.89s (0:01:54)
# 基线 v1.1.12 为 501 passed, 1 skipped；新增 13 条
# （test_resume_and_handoff_bundle.py 11 条 + test_budget_persistence.py 2 条）

$ python -m pytest tests/test_resume_and_handoff_bundle.py -q
11 passed, 1 warning in 12.94s

$ python -m pytest tests/test_budget_persistence.py -q
2 passed in 2.14s

$ python -m pytest tests/test_handoff_and_resume.py tests/test_architecture.py tests/test_evidence_bundle.py tests/test_migrations.py tests/test_state_machine.py tests/test_budget.py -q
38 passed, 1 warning in 23.04s

$ python -m webvuln.cli sim-demo --out <tmp>
exit=0，产出 report.html / report.txt / report.md / report.json（离线闭环未断）

$ cd frontend && npm ci --no-audit --no-fund && npm run build
vite v5.4.21 building for production...
✓ 43 modules transformed.
dist/assets/index-5YsN-VNH.js   150.16 kB │ gzip: 57.25 kB
✓ built in 1.15s
```

### 10.3 明确边界（未做）

- 续跑不代批：待审批决策仍留在原扫描，由 approver/signer 通过原审批流程处理；
- 不做自动定时重试/守护进程：续跑由 submitter/admin 主动调用 HTTP/CLI/前端按钮触发；
- 交接包 `backlog.json` 为明文快照（含目标 URL、接口路径与状态），不含私钥、证据主密钥或口令；
- 未引入新的第三方运行期依赖或前端依赖；`verify_bundle.py` 仍只依赖标准库 + cryptography；
- 未对浏览器端做自动化 E2E 测试（完成后端接口与构建验证，接口行为由 `test_resume_http_api_and_roles` 覆盖）。

## 11. v1.1.14：IDOR 资源归属线索与对象内容差分（2026-12-30，Windows 11 + Python 3.13.12）

> 设计依据见 `design/adr/ADR-0018-idor-owns-resources-and-content-diff.md`。
> 起因：正式集四路三轮 + Canary 独立复判报告中，B 核两路越权类 0/5（S002/S007/S010/S013/S030，
> 第 4 轮 B 原生补测 5/5 复现），根因是清单 `accounts[].owns_resources` 线索未透传、
> 且 1001/1002 响应长度差约 11% 未达 IDOR 的 20% 长度差阈值。

### 11.1 改动摘要

| 缺口 | 处理 |
|---|---|
| 清单声明的 `owns_resources` 未进检测器 | 迁移 v11 新增 `targets.owns_resources`；`CatalogService` 汇总 `accounts[].owns_resources` → `AuthorizerService.submit_target` 落库 → `TargetRegistration` → `IDORDetector` 的 `hint_ids`（排在 3..5 之前优先探测） |
| 同模板不同对象体量接近被判无差异 | `contracts/verdict.py` 新增 `object_diff_verdict`（单点定义，检测器与攻击函数共用）：保留重放逐字节一致与长度差判据，长度差未达标时把明确给出的 `id_a`/`id_b` 归一化为 `<ID>`，归一化后正文仍不同才判对象性成立 |
| 双身份探针复验自有对象 | `FindingCandidate` 新增 `suspect_object_id`（默认空串）；仅当对照对象属于清单声明资源时标注，`IDORAccessProbe` 优先复验它，旧候选与通用相邻对象发现维持 `object_ids[0]` 口径 |

### 11.2 实测输出（命令与结果）

```text
$ python -m pytest -q
520 passed, 1 skipped, 1 warning in 69.75s (0:01:09)
# 基线 v1.1.13 为 514 passed, 1 skipped；新增 6 条 test_idor_owns_resources.py，未改既有断言

$ python -m pytest tests/test_idor_owns_resources.py -q
6 passed in 2.73s

$ python -m webvuln.cli sim-demo --out <tmp>
exit=0，产出 report.html / report.txt / report.md / report.json（离线闭环未断）

# 仿正式集 access_control 语义（5 阳性 + 5 阴性，预算 50 请求/样本）：
# 每样本 39 次请求（原 33 次，+6），5/5 阳性 CONFIRMED，5/5 阴性无 IDOR 结论
```

### 11.3 明确边界（未做）

- 未重跑正式集四路三轮、未修改已有实验报告与 Canary 凭证；本修复只针对越权类候选生成与对象性判定；
- `owns_resources` 只是对象编号线索，双身份逐字节对照仍是确认越权的必要条件；
- 清单未声明 `accounts[].owns_resources` 时行为与 v1.1.13 一致；未引入新第三方依赖。
