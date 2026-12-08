# T-10 评测与交付（测试 / 证据 / 文档 / 回滚）

- 状态：✅ done（v1.0.0 补齐真值集与回滚自动化）
- 归属阶段：M6 / M7
- 依赖：T-01…T-09
- 关联需求：F10 + 全部验收项
- 关联测试：全量 16 文件 73 条

## 目标

让"做了什么、做到什么程度"可被第三方核对：测试可跑、证据可查、文档与代码一致、版本可回滚。

## 交付物

| 类别 | 文件 |
|---|---|
| 测试 | `tests/` 16 个文件 73 条（含判定自测、预算、manifest、LLM 边界、分层守卫、真值集、签名、加密、迁移、靶场端到端） |
| 证据 | `eval/evidence-2026-12-08.md`（v1.0.0 实测输出）、`eval/truth-set-lab.json`（真值集）、`eval/evidence-2026-11-11.md`（v0.2.0 历史） |
| 文档 | `README.md`、`docs/COMPLETION.md`、`brief/`、`design/`、`global.md`、`plan.md`、`tasks/`、`AGENTS.md`、`CONTRIBUTING.md`、`docs/conventions/` |
| 回滚 | `release/rollback.md`（流程） + `scripts/rollback.py`（`snapshot`/`restore`/`verify`/`drill` 四命令，v1.0.0 新增） |
| 脚本 | `scripts/verify.cmd`（一键校验）、`scripts/apply-upgrade.cmd`（合并覆盖）、`scripts/rollback.py`（回滚演练） |

## 验收标准

| # | 判据 | 命令 | 实测（v1.0.0） |
|---|---|---|---|
| 1 | 全量测试通过 | `pytest -q` | **73 passed, 2 warnings in 17.92s** |
| 2 | 离线闭环可跑 | `cli sim-demo` | candidates=2 / auto_executed=2 / finished |
| 3 | 真值集四项非 null | `cli lab-eval --with-crypto` | TP=5 / FP=0 / FN=0 / TN=10（v1.0.2 扩到 15 条），P=R=100% |
| 4 | 回滚可自动演练 | `python scripts/rollback.py drill` | 5 步全通过（造数据→快照→校验→篡改→恢复） |
| 5 | 文档数字有出处 | 每个数字指向 `eval/` | ✅ |
| 6 | 未完成项显式列出 | `docs/COMPLETION.md` §7 | ✅ |

## 遗留（v1.0.0 已解决前两项）

- ~~靶场真值集未部署 → FN/TN 为 `null`~~ → 已用内置离线靶场解决（`webvuln/lab/`）；
- ~~回滚演练未自动化~~ → 已由 `scripts/rollback.py drill` 覆盖；
- 无 CI（测试靠本地 `verify.cmd`）——**仍成立**，属环境限制；
- 唯一告警为第三方弃用提示（`starlette.testclient` → httpx2），非本项目问题。
