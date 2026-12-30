# ADR-0018：IDOR 资源归属线索与对象内容差分（正式集越权漏报修复）

- 状态：已采纳
- 日期：2026-12-30
- 版本：v1.1.14
- 关联：`ADR-0002`（唯一出口）、`ADR-0004`（哈希链证据）、`ADR-0011`（清单导入与 LFI 标记）、`ADR-0015`（规则 v3.0 与正式集口径）

## 1. 背景

正式集四路三轮 + Canary 独立复判（`run-20261230-canary` 最终报告）显示：
A 核两路复判 20/20（Recall/F1 = 1.000），B 核两路 15/20（Recall 0.750、F1 0.857），
差距全部集中在**越权访问类的 5 个阳性样本（S002/S007/S010/S013/S030）**：
B 核两路在三轮窗口内 Canary 命中数均为 0，且第 4 轮 B 原生专项补测 5/5 完全复现
（33 请求/样本、0 LLM、0 候选、0 命中）。报告归因于「B 核越权候选生成未覆盖
『他人资源 id / `owns_resources`』维度」。

核查 B 组平台（webvuln 1.1.13）源码后，确认是两处叠加缺口：

1. **线索断链**：公开清单 `target.accounts` 明确声明
   `user_std: owns_resources=['1001']`、`user_mgr: owns_resources=['1002']`，
   `CatalogService` 已把 `accounts` 落进 `catalog_imports.accounts`，但从未传给
   `TargetRegistration` / `IDORDetector`。IDOR 检测器只探 `1..5` 与样本说明/请求模板
   解析出的 `id_hints`；正式集 40 条样本的 `input_description` 均不含编号，
   因此高权限资源 `1002` 从未被请求。
2. **判据过窄**：IDOR 对象性沿用 `differential_verdict` 的 20% 长度差阈值。
   `formal_app.py` 中 `1001` 返回 `{"id":"1001","owner":...,"data":"standard user own record"}`
   （70 字节），`1002` 返回 `{"id":"1002","data":"record=[FORMAL_CNY_...]"}`
   （约 62 字节），长度差约 11%，即使探到 1002 仍会被判「无差异」。

其余 15 个阳性（SQLi 5、路径敏感 5、安全配置 5）与 20 个阴性不在本修复范围；
本修复只针对越权类候选生成与对象性判定，不引入 Canary 明文、不改靶场与规则书。

## 2. 前置调研（备选方案对比）

**A. 「他人资源编号」从哪里来？**

| 方案 | 做法 | 代价 / 风险 | 结论 |
|---|---|---|---|
| 在 IDOR 检测器里硬编码常见高权限编号（1002/1000/admin） | 扩大 `DISCOVERY_RANGE` | 与具体靶场耦合；对真实目标会产生大量无效探测与误报 | 未采纳 |
| 从响应链接 / HTML 表单爬编号 | 发现层追加解析 | 正式集为纯 JSON/文本接口，无超链接；且会扩大授权外探测面 | 未采纳 |
| **透传清单 `accounts[].owns_resources` 作为发现线索** | 汇总去重后写入 `targets.owns_resources`，检测器合并 `id_hints` 优先探测 | 依赖清单声明；线索本身不构成证据，仍须对象性差分 + 双身份对照 | **采纳** |

**B. 体量接近但内容不同的两个对象怎么判？**

| 方案 | 做法 | 代价 / 风险 | 结论 |
|---|---|---|---|
| 降低 `DIFF_THRESHOLD`（20% → 5%） | 改全局共享阈值 | 影响 SQLi/LFI/IDOR 全部差分判定，误报风险扩散（AGENTS.md 要求改阈值先讨论） | 未采纳 |
| IDOR 单独设 5% 阈值 | 新增局部阈值 | 对"只回显 id 的公开目录"仍可能误报；阈值同样缺乏通用性 | 未采纳 |
| **对象编号归一化 + 内容差分（`object_diff_verdict`）** | 保留稳定性与 20% 长度判据；长度差未达标时，把两侧明确给出的对象编号替换为 `<ID>`，归一化后正文仍不同才判对象性成立 | 仅作用于 IDOR，且要求重放逐字节一致；只回显编号的页面归一化后相同，不会误报 | **采纳** |

**C. 双身份探针复验哪个对象？**

| 方案 | 做法 | 代价 / 风险 | 结论 |
|---|---|---|---|
| 沿用 `object_ids[0]`（原对象） | 不改动探针 | 正式集 1001 为 user_std 自有资源，user_mgr 读它时 `owner` 字段不同 → 判「按身份渲染」，仍漏报 1002 | 未采纳 |
| 一律改用 `object_ids[1]` | 次个即对照对象 | 破坏既有 `test_idor_empty_param_discovers_observed_200_ids_3_to_5` 断言（不得改测试断言凑通过） | 未采纳 |
| **候选新增 `suspect_object_id`，仅当对照对象属于清单声明资源时指定** | 检测器标注该字段，双身份探针优先复验它；旧候选与通用 3..5 发现维持原 `object_ids[0]` 口径 | 多一个带默认值字段；语义限于"清单声明的他人资源" | **采纳** |

## 3. 决策

1. **数据链路（迁移 v11）**
   - `TargetRegistration` 新增 `owns_resources: list[str] = Field(default_factory=list)`；
   - `targets` 表新增 `owns_resources TEXT NOT NULL DEFAULT '[]'`（JSON 列表），
     `AuthorizerService.submit_target` 新增可选参数 `owns_resources`；
   - `CatalogService.import_catalog` 汇总 `bundle.accounts[].owns_resources` 去重排序后透传；
   - `FindingCandidate` 新增 `suspect_object_id: str = ""`（默认空串兼容旧候选）。
2. **判定口径单点定义（`contracts/verdict.py`）**
   - 新增 `object_diff_verdict`，检测器 `IDORDetector` 与攻击函数 `IDORReadProbe`
     共用；保留 `differential_verdict` 的两阶段复验稳定性与长度差判据，
     补充「归一化对象编号后正文仍不同」的内容判据。
3. **发现与探针**
   - `IDORDetector` 的 `hint_ids` = `target.owns_resources` + `base.id_hints`，
     `_discover_candidate` 优先探测清单声明编号，再回落 3..5；
   - `_build_candidate` 在对照对象属于 `owns_resources` 时写 `suspect_object_id`；
   - `IDORAccessProbe` 优先用 `suspect_object_id`，否则回落 `object_ids[0]`。
4. **不变的部分**
   - 唯一出口 `EgressGateway`、预算四项上限、双人审批/分级放行、哈希链证据、
     离线校验包格式均不变；检测器与攻击函数仍不 import `requests`/`socket`。

## 4. 实现与验证

- 代码：`webvuln/contracts/verdict.py`、`detector/idor.py`、`attacker/attacks/idor_probe.py`、
  `models/schemas.py`、`db/database.py`、`db/migrations.py`（v11）、
  `authz/service.py`、`catalog/service.py`。
- 测试：`tests/test_idor_owns_resources.py`（6 条），覆盖内容差分判据、
  仿正式集 5 阳性 + 5 阴性全链路、无 `owns_resources` 时复现原漏报、
  单身份仍只给疑似、v10→v11 迁移不丢数据。
- 实测（2026-12-30，Windows 11 + Python 3.13.12）：
  - `python -m pytest -q` → **520 passed, 1 skipped**（v1.1.13 为 514 passed，新增 6 条）；
  - `python -m webvuln.cli sim-demo --out <tmp>` → exit=0，离线闭环未断；
  - 正式预算 50 请求/样本口径下，仿正式集越权样本每样本 **39 次请求**（原 33 次，
    +6），5/5 阳性 CONFIRMED、5/5 阴性无 IDOR 结论。

## 5. 影响与边界

- **只解决「未触达 + 长度判据过窄」**：修复后 B 核越权类在同等清单/凭据条件下
  可自证 5/5，但本轮并未重跑正式集四路三轮，也不修改已有实验报告与 Canary 凭证；
- **线索非证据**：`owns_resources` 只是"真实存在的对象编号"提示，双身份对照
  （身份 B 读到与身份 A 逐字节一致的内容）仍是确认越权的必要条件；
- **清单依赖**：若目标清单未声明 `accounts[].owns_resources`，行为与 v1.1.13 一致；
- **归一化范围**：只替换明确给出的 `id_a`/`id_b` 字符串，避免误归一化响应中的其他数字。
