# T-11 分层重构与组合根

- 状态：done
- 归属阶段：M1（架构）/ 贯穿
- 依赖：T-01、T-08
- 关联需求：非功能（可维护性）
- 关联测试：`tests/test_architecture.py`（8 条）、全量 73 条回归

## 目标

把 v0.2.0 里"编排 + 写 SQL + 装配"混在一起的结构拆开，
使"新增一个组件"只需改组合根、"换一种存储/传输"只需换适配器，
同时**对外接口与旧测试完全兼容**。

## 交付物

| 文件 | 职责 |
|---|---|
| `webvuln/application/scan_service.py` | 四段闭环编排（原 `pipeline.py`），只依赖契约与仓储 |
| `webvuln/application/evaluation_service.py` | 真值集评测用例 |
| `webvuln/infrastructure/repositories.py` | 全部 SQL（扫描/结论/真值/评测四类仓储） |
| `webvuln/infrastructure/transport.py` | `RequestsTransport`（唯一碰网络的地方） |
| `webvuln/bootstrap.py` | 组合根：分步装配 |
| `webvuln/container.py` | 门面：保持 `c.pipeline` 等属性名不变 |
| `webvuln/pipeline.py` | 兼容垫片（`Pipeline = ScanService`） |
| `webvuln/contracts/{detector,attack,signing}.py` | 新增 `DetectorEngineContract`、`AttackExecutorContract`；待签载荷上移 |

## 验收标准（可判定）

1. `python -m pytest -q` → **73 passed**（旧 35 条一条不少、断言未放宽）；
2. `python -m pytest tests/test_architecture.py -q` → 8 passed：
   - `application/` 不 import `detector`/`attacker`/`agent`/`evidence`/`web`/`requests`；
   - `report/` 与 `web/routers/` 源码中不出现 `SELECT`；
   - `container.py` 不出现 `RequestsTransport(`、`SQLiDetector(`；
3. `python -m webvuln.cli sim-demo --out ./sim_out` → `status=finished`；
4. `python -m webvuln.cli lab-eval --out ./lab_out` → `expected_match=true`。

## 未做/遗留

- `webvuln/sim/viz.py` 仍是 v0.1 的紧凑风格，未按新规范重写（功能正常、无测试覆盖其排版）；
- `webvuln/authz/egress.py` 与 `evidence/protection.py` 仍保留部分单行密集写法，
  属于"能读但不够好"，未在本轮重写以避免引入回归。
