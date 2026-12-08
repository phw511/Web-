# 第二轮缺陷审计（v1.0.1 → v1.0.2）

> 审计时间：2026-12-08
> 方法：读代码 + 本机实测复现，不以"环境缺失"解释缺陷
> 结论：修掉 4 类代码级缺陷，其中 1 类会**直接产出错误结论**；并把真值集从"同源自证"改为"语义驱动"
> 关联：`ADR-0012`、`docs/AUDIT-2026-12-08.md`（第一轮）

## 0. 与第一轮的区别

第一轮修的是"会丢数据、会绕过审批"的缺陷——系统行为异常，容易被发现。
这一轮修的是"系统照常运行、指标照常漂亮"的缺陷：

- 漏洞结论是错的，但报告上写着"已复现"；
- 检测器与攻击函数结论相反，但两边都"有理由"；
- 真值集 100% 准确，但只在自己的靶场上成立。

这类缺陷不会自己暴露，只能靠读代码和构造反例。

---

## 1. 结论层误判：`=` 被当成敏感文件特征

**位置**：`webvuln/attacker/attacks/config_probe.py`

**缺陷**：

```python
matched = r.status_code == 200 and any(m in r.body for m in ("ref:", "Index of /", "[To Parent Directory]", "<?php", "="))
```

`"="` 让**任何返回 200 的 HTML 页面**都命中——每个页面都有 `class="x"`、`href="/y"`。

**影响链**：`matched` → `CandidateState.CONFIRMED` → `EvidenceLevel.REPRODUCED`
（`scan_service.py:257`）。所以这不是"候选误报"，是**最终结论错误**，且带"已复现"
标记、会被签名。

**实测**：

```
正常首页 <div class="hero"><a href="/about">   → matched = True
纯文本 404 页                                  → matched = False
```

**修复**：判据改为按路径选一组"只在该文件里才会出现"的特征短语
（`contracts/verdict.py: CONFIG_SIGNATURES`）。`=`、`<`、`/` 这类通用语法字符
一律不作证据。检测器一侧的 `/.env` 判据同样是 `"="`，一并改掉。

**修复后**：

| 场景 | matched |
|---|---|
| 正常 HTML 首页 | False |
| 404 的 `.git/HEAD` | False |
| 真 `.git/HEAD`（`ref: refs/`） | True |
| `.env` 但返回正常 HTML | False |
| `.env` 真泄露（`DB_PASSWORD=`） | True |

---

## 2. 判定口径三处不一致

**位置**：`detector/sqli.py`（20% + 复验）、`attacks/sqli_probe.py`（20%，不复验）、
`detector/idor.py` + `attacks/idor_probe.py`（15%，不复验）

**缺陷**：同一个页面可以同时得到"不是注入"（检测器）和"已复现"（攻击函数）。
结论最终由攻击函数决定，等于漏洞判定取决于最宽松的那处实现。

**修复**：载荷、错误特征、差异判定、敏感文件特征全部移到 `contracts/verdict.py`，
四处调用同一份 `differential_verdict()`。

**判定语义**：同一请求重放必须**逐字节相同**，否则一律不判命中。放弃"差异 >
N 倍抖动"的阈值法——抖动本身随机，样本少时倍数关系不稳，实测 30 次扫描仍有
5 次误报。

**新增回归**：`test_detector_and_attack_function_agree_on_vulnerable_target` 与
`..._on_dynamic_page`，直接断言两边结论一致。

---

## 3. 真值集是循环论证

**位置**：`webvuln/lab/target.py`

**缺陷**：`if "1'='1" in q` —— 精确匹配检测器发出的字面量。这个 100% 只说明
"检测器能打中为它定制的靶子"。

**实测**：语义等价的载荷落不到同一分支

```
' AND '1'='1    → 命中（检测器当前 payload）
' AND 1=1-- -   → 走错误分支
```

**修复**：靶场改为真的执行 SQL / 模板 / 路径：

| 位置 | 实现 |
|---|---|
| 搜索 | SQLite 内存库，`q` 直接拼进 SQL |
| 页面 | 字符串模板拼接，`q` 不转义 |
| `page` | `posixpath.normpath` 拼接，逃出虚拟根才读系统文件 |
| `id` | 按主键取记录，不校验归属 |

**修复后**（实测）：

```
q=book' AND '1'='1' --   → 4 行（1169 字节）
q=book' AND '1'='2' --   → 0 行（740 字节）   差异 37%
q=book' AND 1=1 --       → 4 行（1165 字节）  语义等价，结果一致
q=book'                  → 500 + "unrecognized token"
page=foo/../bar          → 不判穿越（归一化后仍在根内）
page=....//....//etc/... → 不判穿越（同上）
```

**顺带发现的载荷缺陷**：`' AND '1'='1` 拼进 `LIKE '%{input}%'` 后变成
`LIKE '%' AND '1'='1%'`，尾部 `%'` 让条件恒假——恒真恒假都返回 0 行，布尔检测
在语义化靶场上完全失效。载荷改为带尾部注释符 `' AND '1'='1' -- `。

**反循环论证守卫**：`test_lab_source_has_no_literal_payload_matching` 用正则剥掉
文档字符串后，断言靶场源码里不含 `1'='1`、`1'='2`、`wvxss7k` 这些字面量。

---

## 4. 锚点与链同库

**位置**：`webvuln/evidence/store.py`

**缺陷**：锚点存在 `evidence_anchor` 表，与链在同一个 SQLite 文件里。能改链的人
通常也能改那张表——两边改成一致，`verify()` 就通过。

**修复**：锚点迁到证据根目录的**同级**文件 `evidence.anchor.json`，用 Ed25519
签名覆盖 `(chain_path, head_hash, record_count, updated_at)`。

**四种攻击实测**：

| 攻击 | v1.0.1 | v1.0.2 |
|---|---|---|
| 改锚点 `record_count` | 通过（同库，无签名） | 失败：签名无效 |
| 同时改链与锚点，沿用旧签名 | 通过 | 失败：签名无效 |
| 用另一套密钥重签 | — | 失败：公钥不匹配 |
| 删掉锚点文件 | 通过（退回首次运行） | 失败：锚点缺失 |

**第四行是这一轮新发现的洞**：v1.0.1 的 `_anchor_ok` 在锚点不存在时返回 `True`，
理由是"旧链升级后首次校验"。但这也意味着删掉锚点就退回无基线状态，截断检测
一句话绕过。

修正为：只有**空链**允许没有锚点；链非空却找不到锚点判失败，需运维显式
`rebuild()` 重建（可审计动作，不是自动行为）。

**连带修复**：`scripts/rollback.py` 的快照必须包含锚点文件。否则"备份 → 系统
继续写入 → 事故 → 恢复旧快照"这条路径上，恢复出的链与仍指向新链的锚点不符，
`verify()` 会误报"证据被篡改"。实测该场景：修复前恢复后 `verify()` 为 False，
修复后为 True 且条数正确回退。

---

## 5. 方法论问题：这个 100% 还能信多少

修完之后 `TP=5 / FP=0 / FN=0 / TN=10`，精确率召回率仍是 100%。要诚实说明：

**仍然不能外推的部分**

- 靶场是作者写的，检测器也是作者写的。语义化消除了"字面量匹配"这一层同源，
  但"靶场的漏洞形态恰好是检测器擅长的那几类"这个偏差仍在。
- 负样本 10 条，其中 7 条是同一页面上的惰性参数（`lang` 3 条、`doc` 4 条），另外 3 条是 404 路径。样本量撑不起
  "真实站点 FP 率"这种结论。
- 只在本地 127.0.0.1 的 HTTP 上验证过，没有 HTTPS、没有 WAF、没有真实业务逻辑。

**比 v1.0.1 强在哪**

- 判据来自 SQL 解析器与路径归一化，不来自"检测器发了什么字符串"。换一种写法的
  等价载荷同样命中——这一点是可验证的（`test_lab_semantic.py` 里有 8 个等价载荷）。
- 负样本里的 `Powered by MySQL` 页脚与数据库说明侧栏是真实站点常见写法，用旧
  关键字表跑会立刻暴露误报。
- 结论层的判据不再包含通用字符，正常页面不会被判"已复现"。

**要得到有统计意义的结论**，仍需在 DVWA 或真实目标上复评。这一条留在
`COMPLETION.md` §7 的遗留项里，没有回避。

---

## 6. 变更清单

| 文件 | 变化 |
|---|---|
| `webvuln/contracts/verdict.py` | **新增**：载荷、错误特征、差异判定、敏感文件特征 |
| `webvuln/evidence/anchor.py` | **新增**：外置锚点存储 + 签名 |
| `webvuln/lab/target.py` | 重写：真 SQLite / 真模板 / 真路径 |
| `webvuln/detector/sqli.py` | 改用共用判定；载荷带注释符 |
| `webvuln/detector/idor.py` | 改用共用判定；格式展开 |
| `webvuln/detector/config.py` | 特征表移到契约层；去掉 `"="` |
| `webvuln/attacker/attacks/sqli_probe.py` | 改用共用判定（4 请求含复验） |
| `webvuln/attacker/attacks/idor_probe.py` | 改用共用判定；格式展开 |
| `webvuln/attacker/attacks/config_probe.py` | 按路径选特征；去掉 `"="` |
| `webvuln/evidence/store.py` | 锚点外置；`verify_report()` 给出失败原因 |
| `webvuln/lab/truth.py` | 13 → 15 条（新增 `.env`、`server-status` 负样本） |
| `scripts/rollback.py` | 快照/恢复包含锚点文件 |
| `tests/test_verdict.py` 等 4 个 | **新增** 58 条用例 |
