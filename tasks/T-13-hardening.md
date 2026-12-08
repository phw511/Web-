# T-13 并发安全与出口加固（v1.0.1 缺陷修复）

- 状态：✅ done
- 归属阶段：M5（证据层）/ M7（交付）
- 依赖：T-03（授权层）、T-07（证据层）、T-11（分层）、T-12（真值集）
- 关联需求：非功能约束"并发安全""证据完整性""安全默认值""授权范围""出口 IP"
- 背景材料：`docs/AUDIT-2026-12-08.md`、`design/adr/ADR-0011`

## 目标

v1.0.0 交付后复核出 6 个**本机就能复现**的代码级缺陷。它们不属于"没有 Docker /
没有 node / 没有 API key"那类环境缺失，而是会丢数据、会破坏核心承诺的功能性错误。
本任务的目标是：**让"证据不可篡改""双人审批""SSRF 防护"这三条承诺真正成立**，
并用回归测试钉住，防止再次退化。

## 缺陷与修法

| # | 缺陷 | 实测（修复前） | 修法 |
|---|---|---|---|
| D-01 | 共享 sqlite3 连接无互斥 | 8 线程 480 条只落库 84 条 | `RLock` + WAL + `busy_timeout` |
| D-02 | `append()` 的 `prev_hash` 读改写非原子 | 6 线程 120 条只写 29 条，`verify()`=False | `append()` 整体持锁 |
| D-03 | 默认 JWT 密钥被静默接受 | 可伪造 `role=admin` 令牌并被接受 | `validate_security()` 拒绝启动 |
| D-04 | 授权路径前缀比较 | 5 条越权路径全部放行 | 解码到不动点 + 按段拒绝 `..` |
| D-05 | SSRF TOCTOU + 环境代理绕过 | 钉 127.0.0.1 仍被代理转发 | `send_pinned()` + `trust_env=False` |
| D-06 | 关键字误报 + 布尔判定无对照 | "MySQL" 必误报；动态页 5/30 误报 | 删裸产品名 + 重放复验 |
| D-07 | 哈希链不防尾部截断 | 10 条删到 6 条仍 True | `evidence_anchor` 表（migration v2） |
| D-08 | 导入即建库 | `import webvuln.web.app` 生成 data/ | PEP 562 懒加载 |

## 交付物

| 类别 | 文件 |
|---|---|
| 代码 | `webvuln/db/database.py`、`webvuln/db/migrations.py`、`webvuln/evidence/store.py`、`webvuln/config.py`、`webvuln/authz/egress.py`、`webvuln/contracts/transport.py`、`webvuln/infrastructure/transport.py`、`webvuln/detector/sqli.py`、`webvuln/web/app.py`、`webvuln/lab/target.py`、`webvuln/lab/truth.py` |
| 测试 | `test_concurrency.py`（3）、`test_evidence_anchor.py`（4）、`test_egress_hardening.py`（9）、`test_lab_negatives.py`（6）、`test_security_defaults.py`（11） |
| 文档 | `docs/AUDIT-2026-12-08.md`、`design/adr/ADR-0011`、`eval/evidence-1.0.1.md` |
| 数据 | `eval/truth-set-lab.json`（13 条）、`eval/truth-set.md` |

## 验收标准

| # | 判据 | 命令 | 实测 |
|---|---|---|---|
| 1 | 全量测试通过 | `pytest -q` | **106 passed, 2 warnings in 14.47s** |
| 2 | 并发不丢数据 | `test_concurrency.py` | 480/480、120/120 |
| 3 | 证据链并发后仍自洽 | `test_concurrency.py` | `verify()` = True |
| 4 | 截断可被发现 | `test_evidence_anchor.py` | `verify()` = False |
| 5 | 越权路径全拒 | `test_egress_hardening.py` | 5/5 抛 `EgressDenied` |
| 6 | 校验 IP 即建连 IP | `test_egress_hardening.py` | 钉 127.0.0.1 命中靶场 |
| 7 | 默认密钥拒绝启动 | `test_security_defaults.py` | 抛 `ValueError` |
| 8 | 真值集指标不退化 | `lab-eval` | TP=5 FP=0 FN=0 TN=8 |
| 9 | 回滚演练通过 | `rollback.py drill` | 5/5 |

## 兼容性约束（已验证）

- CLI 命令、HTTP API 路径、`Container` 属性名全部不变；
- `Transport.send()` 仍是抽象方法，老实现与测试替身无需改动；
- 数据库自动迁移到 v2，旧库直接可用；
- **唯一行为变化**：未配置 `WEBVULN_JWT_SECRET` 时 Web 服务不再启动（有意）。

## 遗留

| 项 | 说明 |
|---|---|
| 锚点的残余风险 | 能同时改写 `chain.jsonl` 与数据库的攻击者可连锚点一起改；彻底方案是外部锚点 + 定期签名 |
| 动态页面的漏报 | 布尔判定要求重放响应逐字节相同，动态页面上会漏报——已知取舍，写在检测器 docstring |
| 代理环境 | 默认关闭环境代理；必须走代理的环境需显式 `trust_env=True`，此时 SSRF 校验会失效 |
| 真实站点 FP 率 | 靶场与检测器同源，100% 不可外推；需在 DVWA 或真实目标复评 |
