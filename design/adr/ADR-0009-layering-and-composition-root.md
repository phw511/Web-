# ADR-0009 分层重构：application / infrastructure / 组合根

- 状态：已采纳（2026-12-08，v1.0.0）
- 影响范围：`webvuln/` 全量目录结构、`container.py`、`pipeline.py`
- 关联任务：T-11　关联测试：`tests/test_architecture.py`

## 背景

v0.2.0 的结构是"契约齐、接线乱"：

- `container.py` 用一行 300+ 字符把所有组件 new 出来，改一个组件要动整行；
- `pipeline.py` 同时承担编排、写 SQL、状态机判定；
- 路由层各自写 SQL（`approvals.py` 的待审批查询、`conclusions.py` 的列表、`scans.py` 的列表）；
- `pipeline` 直接 import `DetectorEngine` / `AttackExecutor` 具体类，契约只做了一半。

后果不是"跑不起来"，而是**每次改动都要跨层看代码**：新增一个指标要动 3 个文件，
换一个存储要改 5 处，且没有任何机制阻止依赖反向。

## 前置调研（备选方案）

| 方案 | 做法 | 优点 | 缺点 | 结论 |
|---|---|---|---|---|
| A. 只加注释，不动结构 | 维持现状 | 零风险 | 耦合问题保留，后续每次改动继续付利息 | 否 |
| B. 按"功能"分包（scan/evidence/report 各一个包，包内自带 repo+service+api） | 垂直切片 | 局部内聚高 | 跨功能共享的实体/仓储会重复，本项目共享面大（证据被 3 个功能用） | 否 |
| C. 按"层"分包（contracts / application / infrastructure / interfaces） | 水平分层 + 组合根 | 依赖方向单一、可静态检查、测试可替换适配器 | 需要兼容垫片，短期内多一层跳转 | **采纳** |
| D. 引入 DI 框架（dependency-injector / injector） | 容器自动装配 | 样板少 | 新增第三方依赖（违反"4 个运行期依赖"约束）、隐式装配更难审计 | 否 |

选 C 而不是 D 的关键理由：本项目的第一原则是"可追责"，
**显式装配比自动注入更容易审计**——出问题时能一眼看出"这个实例是谁造的"。

## 决策

1. 新增 `application/`：`ScanService`（原 Pipeline）、`EvaluationService`；
2. 新增 `infrastructure/`：`repositories.py`（全部 SQL）、`transport.py`（唯一碰网络的适配器）；
3. 新增 `bootstrap.py`：组合根，按依赖方向分步装配；`Container` 退化为属性门面；
4. `pipeline.py` 保留为 `Pipeline = ScanService` 的垫片，保证旧调用方不炸；
5. 契约补两个执行侧抽象：`DetectorEngineContract`、`AttackExecutorContract`；
6. "签什么"（`build_conclusion_payload`）上移到 `contracts/signing.py`；
7. 用 `tests/test_architecture.py` 把上述规则变成可执行断言。

## 后果

**正面**

- 新增组件只改 `bootstrap`；换传输/存储只改注入参数；
- 报告层与路由层不再有 SQL，指标口径只有一份；
- 依赖越界会直接测试失败，不依赖人记规范；
- 旧测试 35 条全部保留且未放宽断言（73 条中新增 38 条）。

**负面 / 代价**

- 多了一层目录跳转，新人第一次找"扫描逻辑在哪"要多跳一次（`pipeline.py` 垫片缓解）；
- `ScanService` 构造参数变多（9 个），虽然都是契约，但可读性依赖命名；
- 仍有历史遗留的紧凑写法（`sim/viz.py`、`authz/egress.py` 局部）未重写，
  属于"能读但不够好"，记录在 T-11 的遗留项。

## 验收

```
python -m pytest tests/test_architecture.py -q     # 8 passed
python -m pytest -q                                # 164 passed
python -m webvuln.cli lab-eval --out ./lab_out      # expected_match=true
```
