# 文档入口已迁移

本目录原有的 `README.md` 是与实际代码不符的早期模板（命令指向不存在的 `app` 包），
已于 v0.2.0 重写并移到**仓库根目录**：

- 安装与运行：见 [../README.md](../README.md)
- 六项交付完成情况：见 [COMPLETION.md](COMPLETION.md)
- 需求契约：见 [../brief/requirements.md](../brief/requirements.md)
- 接口/数据/行为规约：见 [../design/spec/](../design/spec/)
- 架构决策与调研：见 [../design/adr/](../design/adr/)

本目录保留的其它文档：

| 文件 | 说明 | 状态 |
|---|---|---|
| `Web漏洞检测工具项目计划书.md` | 课程计划书 v1.2（需求与验收的源头） | 有效 |
| `更新说明.md` | 五次更新的变更记录（反射型 XSS、离线模拟+可视化、v1.0.0 完成态、v1.0.1 缺陷修复、v1.0.2 结论正确性） | 有效 |
| `章节03对照审查记录.md` | 章节03 Evaluation/Observability 对照审查 | 有效；其中"本轮变更清单"已于 v0.2.0 补齐代码 |
| `conventions/code-style.md` | 代码风格与分层约定（v1.0.0 新增） | 有效 |
| `COMPLETION.md` | 六项交付的逐项完成情况与证据索引（v1.0.0 新增） | 有效 |
| `AUDIT-2026-12-08.md` | v1.0.0 → v1.0.1 的安全审计记录：8 个缺陷的复现方法与修复前后对比（v1.0.1 新增） | 有效 |
| `AUDIT-round2-2026-12-08.md` | v1.0.1 → v1.0.2 的第二轮审计：4 类缺陷（结论误判、口径不一致、循环论证、锚点同库）的复现与修复（v1.0.2 新增） | 有效 |
| `README01.md` | v0.1 MVP 的交付说明（历史快照） | 历史存档，不代表当前状态 |
| `requirements.txt` | 依赖清单（已复制到仓库根，Dockerfile 用根部那份） | 冗余但无害 |

## 与本目录平级的其它交付证据（v1.0.0）

| 路径 | 说明 |
|---|---|
| `../eval/truth-set.md` / `../eval/truth-set-lab.json` | 真值集定义与机器可读版本 |
| `../eval/evidence-2026-12-08.md` | v1.0.0 一次完整 `lab-eval` 的实测证据 |
| `../eval/evidence-1.0.1.md` | v1.0.1 复验输出 + 8 个缺陷的定点复验结果 |
| `../eval/evidence-1.0.2.md` | v1.0.2 复验输出 + 4 类缺陷的定点复验结果 |
| `../release/rollback.md` | 回滚演练记录（`scripts/rollback.py drill`） |
| `../plan.md` / `../global.md` | Global Plan 与任务分解（T-01 … T-12） |
| `../tasks/` | 各任务的设计与验收记录 |
| `../design/adr/ADR-0009`、`ADR-0010`、`ADR-0011`、`ADR-0012` | 分层与组合根、离线靶场作为真值源、并发安全与出口加固、靶场语义化与判定口径统一 |

> 历史存档类文档不删除：它们是"版本演进"的证据；但**以根 README 与 `brief/`、`design/` 为准**。
