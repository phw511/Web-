# 发布与回滚（release/rollback.md）

> 验收项"可回滚"的落地口径：**旧版本能干净启动，历史证据能恢复并通过 `verify()`**。
> 现状（1.0.0）：流程 + **自动化脚本** 都已落地，`scripts/rollback.py drill` 一条命令跑完
> "快照 → 篡改 → 恢复 → 校验"，2026-12-08 实测通过（见 `eval/evidence-2026-12-08.md` §4）。
> 本仓库交付时**没有 `.git` 目录**，所以第 2 步的版本库需自行初始化。

## 1. 版本记录

| 版本 | 内容 | 证据 |
|---|---|---|
| 0.1.0 | 四段闭环 MVP（SQLi 单类）、双人审批、哈希链、Web/CLI | `docs/README01.md` |
| 0.2.0 | 预算四项强制、app_version、manifest 逐条索引、审批角色下沉、LLM 骨架 | `eval/evidence-2026-11-11.md` |
| 0.3.0（中间版） | 证据加密、结论签名、迁移、IDOR/配置检测器（**未跑通，勿用**） | `中间版本说明.txt` |
| 1.0.0 | 分层重构、真值集评测、离线靶场、前端图表、回滚自动化 | `eval/evidence-2026-12-08.md` |
| 1.0.1 | 并发安全、默认密钥拒绝启动、路径越权与 SSRF 加固、检测器误报、证据链锚点 | `eval/evidence-1.0.1.md`、`docs/AUDIT-2026-12-08.md` |
| 1.0.2 | 结论层误判、判定口径统一、靶场语义化、锚点外置签名 | `eval/evidence-1.0.2.md`、`docs/AUDIT-round2-2026-12-08.md` |

## 2. 第一次发布（初始化版本库）

```powershell
cd C:\Users\Lenovo\Desktop\Web--main

git init
git add .
git commit -m "chore: v0.2.0 baseline (35 tests passed, sim-demo finished)"
git tag -a v0.2.0 -m "v0.2.0: budget guard + app_version + manifest index"

# 可选：推到远端
git remote add origin <repo-url>
git push -u origin main --tags
```

> 提交前确认 `.gitignore` 已忽略 `data/`、`evidence/`、`sim_out/`、`.venv/`、`node_modules/`，
> 避免把运行产物和虚拟环境提交进去。

## 3. 日常发布流程

```powershell
git checkout -b release/0.3.0
# … 改动 …
.\.venv\Scripts\python.exe -m pytest -q          # 必须全绿
.\.venv\Scripts\python.exe -m webvuln.cli sim-demo --out .\sim_out
# 更新 docs/COMPLETION.md 与 eval/evidence-<日期>.md
git commit -am "release: 0.3.0"
git tag -a v0.3.0 -m "v0.3.0"
```

**发布门（缺一不可）**

- [ ] `pytest -q` 全绿，输出已贴进 `eval/evidence-<日期>.md`
- [ ] `sim-demo` 跑通（status=finished）
- [ ] `docs/COMPLETION.md` 的"未完成项"已更新
- [ ] 版本号三处一致：`webvuln/__init__.py`、`webvuln/config.py`、`frontend/package.json`
- [ ] 无新增未评审依赖

## 4. 回滚

### 4.1 代码回滚（保留历史）

```powershell
git checkout v0.2.0                     # 临时查看/验证旧版本
# 或：另开分支基于旧 tag 修复
git switch -c hotfix/from-0.2.0 v0.2.0
```

### 4.2 撤销某次提交（推荐，保留审计轨迹）

```powershell
git revert <commit>
```

> 不要用 `git reset --hard` 推送到共享分支——会抹掉历史，与"可追溯"原则冲突。

## 5. 证据恢复验证（自动化）

### 5.1 一条命令的完整演练（推荐）

```
python scripts\rollback.py drill
```

它会依次做：生成真实数据（`lab-eval`）→ 打快照 → 校验 → **篡改证据链一行** →
确认校验失败 → 从快照恢复 → 再次校验并比对 head 哈希。全通过才打印"演练通过"。

> ⚠️ **备份证据时别漏掉锚点文件**。v1.0.2 起锚点在证据目录**之外**
> （`evidence/` → `evidence.anchor.json`），里面记着链头哈希与记录数并带签名。
> 只备份 `evidence/` 而不备份它，恢复后 `verify()` 会报"锚点缺失"——
> 这不是误报，是它确实无法确认链未被截断。
>
> `rollback.py snapshot` / `restore` 已经自动处理这一对文件，手工备份时请注意。

实测输出（2026-12-08）：

```
[3/5] 校验快照本身 ...  verified=True 记录 27 条，版本 1.0.0
[4/5] 模拟事故：篡改证据链一行 ...
  verified=False （期望 False：篡改必须被发现）
[5/5] 从快照恢复并校验 ...
  verified=True 记录 27 条，版本 1.0.0
  head=5b15c4d8ff72077f… 与快照一致=True
```

### 5.2 分步使用（对真实数据）

```
python scripts\rollback.py snapshot --out snapshots\before-upgrade
python scripts\rollback.py verify
python scripts\rollback.py restore --snapshot snapshots\before-upgrade
```

`restore` 会先把当前 `data/app.db` 与 `evidence/` 备份成 `*.bak-<时间戳>`，再覆盖，
最后自动调用平台自己的 `verify-evidence` 校验——校验逻辑不在此脚本里复制一份。

### 5.3 手工方式（无 Python 环境时）

```powershell
# 1) 备份当前证据目录
Copy-Item .\evidence -Destination .\evidence-backup-20261111 -Recurse

# 2) 恢复到"新目录"，模拟换机/迁移
Copy-Item .\evidence-backup-20261111 -Destination .\evidence-restored -Recurse

# 3) 用恢复后的目录校验（不改代码，只改配置）
$env:WEBVULN_EVIDENCE_DIR=".\evidence-restored"
.\.venv\Scripts\python.exe -m webvuln.cli verify-evidence
# 期望："verified": true，且 record_count 与原目录一致
```

**判定标准**：`manifest.verified == true` 且 `record_count` 不变 → 证据可恢复。
若为 `false`，说明备份/恢复过程破坏了链（例如用了会改换行符的工具），需重来。

## 6. 数据（SQLite）回滚

- SQLite 是索引层，真身是 `chain.jsonl`；**证据链优先恢复**；
- 若 DB 与证据不一致：以证据为准，删 `data/app.db` 与 `evidence/evidence_index` 重建即可
  （代价：失去 SQL 查询索引，但证据本身完整）；
- 破坏性 schema 变更必须写迁移脚本 + 在此处记录回退语句。

## 7. 已知限制

- 回滚脚本是 Python（`scripts/rollback.py`），未提供 `.ps1` 版本；脚本只依赖标准库，
  即使项目代码坏了也能跑（证据校验通过子进程调用平台 CLI 完成）；
- 回滚演练未在 CI 中执行，靠人工按本文操作；
- 证据链是全局单文件：若跨版本追加，旧版本程序也能读（`app_version` 为空不入哈希），
  但**旧版本程序不认识新 kind**（如 `budget_exceeded`）——读取时不报错，只是不解读。
