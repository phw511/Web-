# 六项交付完成情况对照

> 对应课程"完成情况"勾选项（共 6 项）。本表只写**仓库里真实存在**的文件与**实测**结果。
> 最后核对时间：2026-12-08　版本：**1.0.2**

## 总览

| # | 勾选项 | 状态 | 主要落点 |
|---|---|---|---|
| 1 | 需求 | 完成 | `brief/requirements.md` |
| 2 | 规约 | 完成 | `design/spec/contracts.md`、`data-model.md`、`behavior.md` |
| 3 | ADR（含前置调研） | 完成 | `design/adr/ADR-0001…0012` |
| 4 | 项目级 Harness | 完成 | `AGENTS.md`、`CONTRIBUTING.md`、`docs/conventions/*`、`tests/test_architecture.py` |
| 5 | Global / Plan / Tasks | 完成 | `global.md`、`plan.md`、`tasks/T-01…T-12` |
| 6 | 可执行/验证的部分代码 + 评测证据 | 完成 | `webvuln/`、`tests/`（164 passed）、`eval/evidence-1.0.2.md` |

## 1. 需求

| 内容 | 位置 |
|---|---|
| 功能需求 F1–F10（含验收口径） | `brief/requirements.md` §2 |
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
