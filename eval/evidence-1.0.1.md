# 运行证据记录：2026-12-08（v1.0.1 复验）

> 环境：Windows 11 (26200)，Python 3.13.12，无 Docker，无 GPU。
> 目的：记录 v1.0.1 修复后的实测输出，与 `eval/evidence-2026-12-08.md`（v1.0.0）对照。

## 1. 全量测试

```
$ python -m pytest -q
106 passed, 2 warnings in 14.47s
```

两个告警均来自第三方，非本项目代码：

- `opentelemetry._logs` 在 fastapi.telemetry 中已弃用；
- `starlette.testclient` 建议改用 `httpx2`。

### 测试构成

| 分类 | 文件数 | 说明 |
|---|---|---|
| v0.2.0 起的原有测试 | 9 | 未放宽任何断言 |
| v1.0.0 新增 | 7 | 分层守卫、真值集、签名、加密、迁移、靶场端到端、审批执行 |
| **v1.0.1 新增** | **5** | `test_concurrency` / `test_evidence_anchor` / `test_egress_hardening` / `test_lab_negatives` / `test_security_defaults` |
| 合计 | **23** | 106 条用例 |

## 2. 离线靶场评测（含加密与签名）

```
$ python -m webvuln.cli lab-eval --out .\lab_out --with-crypto

scan_id       = scan-735c51175508
candidates    = 5
pending_approval = 1        （中危 LFI 走人工审批）

metrics:
  TP = 5    FP = 0    FN = 0    TN = 8    INCONCLUSIVE = 0
  PRECISION = 1.0     RECALL = 1.0
  truth_total = 13    truth_vulnerable = 5

expected       = {TP:5, FP:0, FN:0, TN:8}
expected_match = true

evidence_verified = true
evidence_records  = 32
protection:
  encryption_enabled = true
  encrypted_records  = 32          （32/32 全部密文）
  decrypt_error      = ""
  signing_enabled    = true
  signature_verification_enabled = true
signatures_valid = true
```

## 3. 回滚演练

```
$ python scripts\rollback.py drill
[1/5] 生成一份真实数据（离线靶场评测）... 完成
[2/5] 打快照 ... head=2412a9689972a8e2… records=27
[3/5] 校验快照本身 ... verified=True 记录 27 条，版本 1.0.1
[4/5] 模拟事故：篡改证据链一行 ... verified=False （期望 False：篡改必须被发现）
[5/5] 从快照恢复并校验 ... verified=True 记录 27 条，版本 1.0.1
       head=2412a9689972a8e2… 与快照一致=True

演练通过：快照可恢复、篡改可发现、恢复后可校验。
```

## 4. 缺陷修复的定点复验

| 缺陷 | 复验方式 | 结果 |
|---|---|---|
| D-01 并发写丢数据 | 8 线程 × 60 条 | **480 / 480**，零异常（v1.0.0：84 / 480） |
| D-02 并发写链断裂 | 6 线程 × 20 条 | **120 / 120**，`verify()`=**True**（v1.0.0：29 / 120，False） |
| D-03 默认密钥伪造 | `Settings().validate_security()` | **抛 ValueError**；伪造令牌仍可被验签（证明风险真实存在） |
| D-04 路径越权 | 5 条越权路径 | **5/5 抛 EgressDenied**（v1.0.0：5/5 放行） |
| D-05 SSRF 钉 IP | 真实 HTTP 打到本地靶场 | 钉 127.0.0.1 → 200；钉 127.0.0.2 → ConnectionError；不钉 → ConnectionError |
| D-06 关键字误报 | 旧关键字表 vs 新表跑同一靶场 | 旧：报 `q,page,id,lang,doc`（4 误报）；新：只报 `q` |
| D-06b 动态长度误报 | 随机长度网关 × 20 次 | **0/20**（v1.0.0：5/30） |
| D-07 尾部截断 | 10 条删到 6 条 | `verify()`=**False**（v1.0.0：True） |
| D-08 导入副作用 | `import webvuln.web.app` | 不生成 `data/` 与 `evidence/` |

## 5. 与 v1.0.0 的差异汇总

| 项 | v1.0.0 | v1.0.1 |
|---|---|---|
| 测试 | 73 / 16 文件 | 106 / 23 文件 |
| 真值集 | 10 条（5 正 5 负） | 13 条（5 正 8 负） |
| TP/FP/FN/TN | 5/0/0/5 | 5/0/0/8 |
| 证据记录 | 32 条 | 32 条 |
| 加密覆盖 | 32/32 | 32/32 |
| 数据库 schema | v1 | v2（新增 `evidence_anchor`） |
| 默认密钥 | 静默接受 | 拒绝启动 |

## 6. 仍未验证（与 v1.0.0 相同，属环境限制）

| 项 | 原因 |
|---|---|
| 前端 `npm run build` | 本机 node v22 可用，但未安装依赖；`Stats.vue` 未经编译 |
| DVWA 真实靶场 | 无 Docker；真值改用内置离线靶场 |
| 真实 LLM 接入 | 无 API key；只保留可插拔骨架 + 离线 `ScriptedLLM` |
| Docker 镜像 | 无 Docker，`Dockerfile.*` 与 compose 未实跑 |
| 高危攻击函数 | 白名单内暂无 high 风险函数 |

> 与 v1.0.0 不同：以上四项**不是代码缺陷**，是"没有对应环境"。v1.0.0 的 6 个缺陷
> 属于另一类——本机就能复现的功能性错误，已全部修复并有回归测试。
