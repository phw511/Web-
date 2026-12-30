# 变更清单

## v1.1.14（2026-12-30）：IDOR 资源归属线索透传 + 对象内容差分（正式集越权漏报修复）

> 基准：v1.1.13。设计依据 `design/adr/ADR-0018-idor-owns-resources-and-content-diff.md`。
> 实测：`python -m pytest -q` → **520 passed, 1 skipped**（78.76s；新增
> `tests/test_idor_owns_resources.py` 5 条）；`sim-demo` 离线闭环 exit=0；
> 仿正式集越权 5 阳性 + 5 阴性在 50 请求/样本预算下每样本 39 请求、5/5 CONFIRMED、
> 5/5 阴性无结论（详见 `docs/COMPLETION.md` §11）。

- 迁移 v11（`db/migrations.py`、`db/database.py`）：`targets.owns_resources` 列（JSON 列表，默认 `[]`）。
- 线索透传（`models/schemas.py`、`authz/service.py`、`catalog/service.py`）：`TargetRegistration`
  新增 `owns_resources`，清单导入汇总 `accounts[].owns_resources` 去重排序落库；
  `FindingCandidate` 新增 `suspect_object_id`（默认空串）。
- 判定口径（`contracts/verdict.py`）：新增 `object_diff_verdict`（对象编号归一化 + 内容差分，
  保留重放稳定性与长度差判据），检测器与攻击函数单点共用。
- 检测与探针（`detector/idor.py`、`attacker/attacks/idor_probe.py`）：`hint_ids` 合并
  `target.owns_resources` 与 `base.id_hints` 并优先探测；`IDORAccessProbe` 优先复验
  `suspect_object_id`；双身份对照与低危放行语义不变。
- 版本号：`webvuln/__init__.py` 与 `Settings.app_version` 1.1.13 → **1.1.14**。

## v1.1.13（2026-12-24）：中断扫描续跑 + 交接清单四类覆盖 + 独立交接包 + 预算状态持久化

> 基准：v1.1.12。设计依据 `design/adr/ADR-0017-resume-handoff-bundle-and-budget-persistence.md`。
> 实测：`python -m pytest -q` → **514 passed, 1 skipped**（v1.1.12 为 501 passed；新增
> `test_resume_and_handoff_bundle.py` 11 条 + `test_budget_persistence.py` 2 条）；
> `sim-demo` 离线闭环 exit=0；前端 `npm run build` 通过（详见 `docs/COMPLETION.md` §10）。

- 迁移 v10（`db/migrations.py`、`db/database.py`）：`scans.parent_scan_id` + 索引 `idx_scans_parent`
  （索引只在迁移中建）；新表 `budget_state`。
- 交接清单（`application/handoff_service.py`）：`snapshot()/seal()` 的 backlog 由两类扩为四类
  `pending_targets / pending_decisions / interrupted_scans / approved_unexecuted`，每条附结构化
  `next_action{action,role,http,cli,web}`；`pending_count` 为四类之和，`handoff_digest` 对四类取摘要。
- 续跑（`application/scan_service.py`）：`resume_scan(parent_scan_id, username, sample_ids=None)`
  新建子扫描，按候选签名遍历祖先链对账——已执行不重发、已批准沿用原审批执行、待审批/已否决/已结论
  跳过不复制审批单、其余正常处理；写 `scan_start.parent_scan_id` 与 `resume_plan` 证据；
  同父只允许续跑一次；`run_scan` 在中断/有 pending/续跑结束时自动 seal 交接证据。
- 入口：`POST /api/scans/{scan_id}/resume`（201，submitter/admin）、CLI `resume --scan --user [--sample]`、
  前端扫描页交接卡片展示中断扫描/已批未执行并提供「续跑」按钮。
- 独立交接包（`evidence/handoff_bundle.py`、`verify_bundle.py`、`cli.py handoff --out`）：
  `bundle_type=handoff`，7 文件（`records.jsonl` 密文 + `backlog.json` 明文快照 + 交接级锚点签
  `records_root` 与 `backlog_sha256` + 公钥 + manifest + SHA256SUMS + README）；离线校验新增
  `BACKLOG_HASH_MISMATCH`、缺失 `backlog.json` 报 `BUNDLE_INCOMPLETE`；单扫描包口径不变。
- 预算持久化（`budget.py`、`bootstrap.py`、`infrastructure/repositories.py`）：`BudgetGuard(settings, store=...)`
  每次状态变更落 `budget_state`，重启恢复轮次/请求/活跃耗时/暂停态（暂停中停机不计、未暂停计入）。
- 版本号：`webvuln/__init__.py` 与 `Settings.app_version` 1.1.11 → **1.1.13**。

## v1.1.12（2026-12-23）：审批人离线堆积的链内交接 + 扫描视图持久化

> 设计依据 `design/adr/ADR-0016-offline-approver-handoff-and-scan-view.md`；实测 501 passed, 1 skipped
> （详见 `docs/COMPLETION.md` §9）。

- 新增 `HandoffService` 与链内 `kind=handoff` 记录（`scan_id=handoff-backlog`），只交接不代批；
  `GET /api/approvals/backlog`、`POST /api/approvals/handoff`、CLI `handoff [--seal]`。
- `FileEvidenceStore.verify_scan()` 以全局链顺序对账，允许 `handoff` 记录夹在扫描记录之间。
- 前端 `/scans/:scanId` 持久化扫描视图、最近扫描列表、轮询/聚焦刷新与堆积交接卡片。

## v1.1.11（2026-12-23）：CR-2026-002 落地——reject 归证据不足 + 签署须有攻击证据 + 证据包离线独立校验

> 基准：v1.1.10（`a0f412e`）。按 A 组《CR-2026-002 需求变更申请单》两项必须变更落地
> （CR-01 P0 / CR-02 P1），冻结数值（50 次请求 / 10 轮决策 / 300 秒 / LLM 四条款）不动。
> 实测：`python -m pytest -q` → **493 passed, 1 skipped, 0 failed**（v1.1.10 为 479 passed：
> 新增 `test_reject_and_signing.py` 4 条、`test_evidence_bundle.py` 8 条、`test_architecture.py` 2 条）；
> `lab-eval --with-crypto` → TP=5 / FP=0 / FN=0 / TN=10、`expected_match=true`、
> `evidence_records=33`、33/33 加密且验签通过；干净 venv（仅装 `cryptography`）校验真实
> PRAC-003 扫描证据包 → 退出码 0、`valid=true`（详见 `docs/COMPLETION.md` §8）。

### 一、CR-01：LLM reject 结论语义修正 + 签署门槛

- `application/scan_service.py`：`reject`（不验证）分支结论由 `REJECTED` 改为
  `INCONCLUSIVE`（证据不足），`decided_by="agent:<source>-reject"` 不变，对外映射
  `INCONCLUSIVE`；不执行攻击、不耗攻击请求、不写 attack 证据。不再有 `REJECTED` 自动生产者。
- 返回值/计数：`run_scan` 结果新增 `agent_reject`（reject 候选数），`rejected` 保留为兼容别名；
  `report/reporter.py`：`summary.metrics` 与 `metrics_global` 新增 `agent_reject`
  （`decided_by LIKE '%-reject'` 的结论数），报告指标行打印 `不验证(agent_reject)=N`。
- 签署门槛：`sign_conclusion` 在状态校验（仅 CONFIRMED/REJECTED）之后，要求
  `ScanRepository.has_attack_evidence(candidate_id)`——`attack_runs` 经 `decisions.candidate_id`
  关联到该候选存在记录；否则 `AuthorizationError` → API **400**。历史遗留的无证据
  `REJECTED` 同样拒签；有攻击证据的历史 `REJECTED` 可正常签署。
- `infrastructure/repositories.py`：新增 `ScanRepository.has_attack_evidence`、
  `ConclusionRepository.agent_reject_count`；`ConclusionRepository.list` 每行返回
  `has_attack_evidence`（EXISTS 子查询）。
- `frontend/src/views/Scans.vue`：签署按钮条件增加 `c.has_attack_evidence`；提示文案同步；
  指标行显示 `不验证(agent_reject)`。
- 测试：新增 `tests/test_reject_and_signing.py`（4 条）；`tests/test_contract_v115.py` 的
  reject 用例按书面口径改写为 `test_llm_reject_decision_skips_attack_and_maps_to_inconclusive`
  （仍断言不耗攻击请求/留痕/对外状态，并新增 `agent_reject=1`、无 REJECTED 行、INCONCLUSIVE
  映射断言——属口径修正，非放松断言）。
- 文档：`brief/requirements.md` §2（新增 F11）/§4（签署门槛）/§5/§7、`design/spec/behavior.md`
  §1/§2/§7/§7.1/§8/§9、`review/对照承诺落实清单-v1.1.5-2026-12-19.md` §4、`ADR-0015`。
- 口径说明：四态分布（REJECTED→0、INCONCLUSIVE↑）属语义修正，不是检出能力回退；
  TP/FP/FN/TN 与完成率不变。

### 二、CR-02：自包含证据包导出 + 离线独立校验

- 新增 `webvuln/evidence/bundle.py`：`export_scan_bundle(store, signer, scan_id, out, ...)`
  - 导出 7 条目：`records.jsonl`（该扫描记录、链顺序、**保持密文**）、`evidence.anchor.json`
    （导出时由平台 Ed25519 私钥签名的扫描级锚点：scan_id / chain_path / first_hash /
    head_hash / record_count / records_root / updated_at + signature）、`public_key.b64`、
    `manifest.json`、`evaluation-ref.json`、`SHA256SUMS`、`README.txt`；
  - `records_root = sha256(逐条 hash + "\n")` 同时钉住记录集合、顺序与链头；私钥/主密钥不入包；
    只读导出（不改链、不写库）；`--out *.zip` 打 zip。
- `webvuln/evidence/store.py`：新增 `export_raw_lines(scan_id)`（按链顺序返回原始 JSON 行）。
- 新增顶层 `webvuln/verify_bundle.py`：`python -m webvuln.verify_bundle <dir|zip>`（或单文件运行），
  仅依赖标准库 + `cryptography`，不 import webvuln 任何层、不读库/配置/私钥、不启 FastAPI；
  固定输出 `{valid, head_hash, record_count, anchor_ok, anchor_signature_ok, errors[]}`，退出码 0/1。
  五类篡改可区分错误码：改 payload `RECORD_HASH_MISMATCH`、尾部截断 `ANCHOR_COUNT_MISMATCH`、
  同长度替换/换序 `ANCHOR_RECORDS_ROOT_MISMATCH`、替换锚点 `ANCHOR_SCAN_MISMATCH`、
  换私钥重签锚点 `ANCHOR_SIGNATURE_INVALID`；另有 `FILE_HASH_MISMATCH`/`BUNDLE_INCOMPLETE`/
  `ANCHOR_UNSIGNED`/`PUBLIC_KEY_INVALID`/`RECORD_JSON_INVALID`/`BUNDLE_PARSE_ERROR`。
- `webvuln/cli.py`：新增 `evidence export --scan <id> --out <dir|zip>`。
- 测试：新增 `tests/test_evidence_bundle.py`（8 条：目录/zip 正常包、五类篡改（篡改后重算
  SHA256SUMS 证明不靠文件摘要）、CLI 导出 → 干净目录校验）；`tests/test_architecture.py`
  新增离线校验器白名单（仅标准库 + cryptography，不得 import webvuln）与 bundle 不触网守卫。
- 文档：`ADR-0014`、`design/spec/behavior.md` §10、`brief/requirements.md` §2 F11/§5/§7、
  `docs/COMPLETION.md` §8。
- 版本号：`webvuln/__init__.py` 与 `Settings.app_version` 1.1.8 → **1.1.11**。

## v1.1.10（2026-12-23）：OR 语境 SQLi 载荷 / IDOR 不假设编号从 1 开始 / LFI 受限正文与标注提示

> 基准：v1.1.9。针对三项反馈做离线修正：SQLi 布尔载荷改 OR 语境并在无差异时补做 UNION
> 回显复核；IDOR 在 1、2 不可用时扩大编号来源并传入探针；LFI 纳入 `key=[value]` 受限正文
> 形态与空标注显式提示。练习靶场可运行件仍不在手边，**未对 127.0.0.1:19001 实机复跑**。
> 实测：`python -m pytest -q` → **479 passed, 1 skipped, 0 failed**（v1.1.9 为 465 passed）；
> `lab-eval --with-crypto`：TP=5 / FP=0 / FN=0 / TN=10、`expected_match=true`、
> `evidence_records=33`、33/33 加密且验签通过；`sim-demo` 正常结束（`auto_executed=2`）。

### 一、SQLi 三形态载荷 + 候选记录命中载荷 + UNION 回显复核

- `contracts/verdict.py`：引号形态改为 OR 语境 `' OR '1'='1' -- ` / `' OR '1'='2' -- `；
  新增前导单引号+数值形态 `' OR 1=1 -- ` / `' OR 1=2 -- `；保留纯数值 `0 OR 1=1 -- ` /
  `0 OR 1=2 -- `。`sqli_boolean_pairs(value)`：数字取值先试纯数值，空值先试引号形态再回落
  数值，普通非数字取值只试两种引号形态（纯数值 `0 OR ...` 拼在普通字符串后既破坏字面量
  也构不成合法数值表达式，试了只耗预算）。
- 新增 `sql_control_payload()` 作为等长对照的单点实现，检测器与探针共用；检测器
  `_boolean_signal_detail` / `_supplementary_detail` 记录本参数实际命中的载荷。
- `FindingCandidate.matched_payload`（迁移 v9 `candidates.matched_payload`）：检测阶段命中的
  载荷随候选落库，攻击阶段从库取回候选后仍可精确重放。
- `sqli_boolean_probe`：三种布尔形态都无差异时，优先重放候选记录的 UNION 载荷（旧候选或
  未记录时兜底标准 UNION 载荷）并与等长对照各发两次做回显复核；`side_effects` 同步为
  最多 16 次只读 GET。注意：`matched_payload` 不做 `strip()`，尾部空格属于 `-- ` 注释符。

### 二、IDOR 不假设对象编号从 1 开始（`object_ids` + 清单编号线索）

- `detector/idor.py`：
  - 1 为 200、2 非 200 时，继续探测 3..5 与清单编号线索，找到第二个 200 对象与 1 互比；
  - 1、2 均非 200 时不立即放弃，改探 3..5 与清单线索，取实际返回 200 的编号做互比
    （只找到一个 200 时再试相邻编号；仍不足两个 200 则不产候选）；
  - 检测阶段确认的对象编号写入 `FindingCandidate.object_ids`（迁移 v9 `candidates.object_ids`）。
  - 原有 1/2 互比逻辑与"至少一方 200"的降级口径保留；非空参数基线非 200 仍直接放弃。
- `catalog/importer.py` 新增 `extract_id_hints()`：从 `input_description` / `request_template`
  提取单个编号或编号段（`1001-1003` / `1001~1003` / `1001至1003`），限量 5 个，排除 `v1`、
  `api2` 这类版本号；`CatalogService.endpoints_for()` → `DiscoveredEndpoint.id_hints` →
  `DetectorEngine` 写入 `HttpSpec.id_hints` 元数据（不发送给目标）。
- `IDORReadProbe` 空参优先按 `object_ids[0]` 对 `object_ids[1]` 复验；`IDORAccessProbe`
  空参优先访问 `object_ids[0]`；没有记录时才回落到 1→2 / 1。

### 三、LFI 受限正文形态 + 空标注显式提示

- `contracts/verdict.py` 新增 `LFI_RESTRICTED_PAIR_PATTERN`（`key=[value]` 这类键值对）：
  与 `flag{...}` 一样属于"提示但需基线复核"的候选特征，命中后必须确认同一串不在未注入
  基线响应中才算证据（基线已存在则不算）；检测器与两个 LFI 探针经同一个
  `lfi_content_verdict` 自动获得该口径。
- `catalog/service.py`：`lfi_markers` 为空时在导入结果 `warnings` 追加显式提示——受限正文
  类样本无法只靠通用特征可靠确认，需第三方随公开包下发标注文件并通过 `--lfi-markers`
  （或 API `lfi_markers`）导入；CLI 打印与 API 响应直接带出。

### 四、测试覆盖

新增/调整 `tests/test_v119_practice_fixes.py`（v1.1.10 部分）与 `tests/test_lab_semantic.py`：
三形态载荷排序与请求序列、检测器记录 UNION 载荷后探针精确重放、旧候选兜底 UNION、
IDOR 3..5 发现/清单编号线索/1 可用但 2 缺失、探针使用 `object_ids`、`extract_id_hints`、
`key=[value]` 判定与基线排除、检测器/探针命中、空标注导入提示、候选新字段持久化与 v8→v9 迁移。

## v1.1.9（2026-12-23）：清单样本验证补齐（SQLi 双形态 / IDOR 空参 / LFI 标记口径）

> 基准：v1.1.8。起因是第三方练习靶场样本参数值全为空串，现有 SQLi 布尔载荷只覆盖
> 引号上下文、IDOR 对空参不探测、LFI 只认系统文件行。本轮按确认口径做离线修正与验证；
> 练习靶场可运行件不在手边，**未做实机复跑**。
> 实测（2026-12-23，Python 3.13.14 / Windows）：`python -m pytest -q` →
> **465 passed, 1 skipped, 0 failed**（基线 439 passed，新增 `tests/test_v119_practice_fixes.py` 26 条）；
> `python -m webvuln.cli lab-eval --out <dir> --with-crypto`：TP=5 / FP=0 / FN=0 / TN=10、
> `expected_match=true`、`evidence_records=33`、33/33 加密、签名验签通过；
> `sim-demo` 正常结束（`auto_executed=2`、`pending_approval=0`）。**未提交、未推送**。

### 一、SQLi 布尔载荷双形态（`contracts/verdict.py` + `detector/sqli.py` + `attacker/attacks/sqli_probe.py`）

- 新增 `SQLI_NUM_TRUE_PAYLOAD = "0 OR 1=1 -- "` / `SQLI_NUM_FALSE_PAYLOAD = "0 OR 1=2 -- "`
  与 `sqli_boolean_pairs(value)`：纯数字取值先试数值形态，其余（含清单导入的空串）先试引号形态；
  命中即停，只有第一种形态不成立才发第二种的请求。
- 数值形态用 `0 OR ...` 而不是后缀 ` AND 1=1 -- `：清单参数值为空串时，后缀拼上去是
  `WHERE id =  AND 1=1`（恒真恒假同为语法错误，没有差分）；`0 OR ...` 拼在空串或数字后都成立，
  拼进字符串上下文则只是普通文本，不会误报。
- 检测器 `_boolean_signal` 与攻击函数 `SQLiBooleanProbe` 共用 `sqli_boolean_pairs`；攻击函数
  最多 8 次只读 GET（原 4 次），`side_effects` 同步更新。
- 覆盖：数值上下文空参命中且检测器/攻击函数一致、数字取值数值形态优先且命中即停、
  字符串上下文空参仍命中。

### 二、IDOR 空参默认对象值 + 降级互比 + 探针统一（`detector/idor.py` + `attacker/attacks/idor_probe.py`）

- `object_alternative("")` 返回 `"1"`；新增 `fill_empty_object_params()`（空值补 `"1"`，非空原样保留）。
- 检测器：空参先用 `"1"` 重建基线（原对象 1、相邻对象 2）；基线非 200 时仅对空参降级为
  1/2 两候选互比（各自重放稳定、至少一方 200、无拒绝措辞），普通参数维持原口径直接放弃。
  修正了"先按 200 过滤再进互比分支"导致降级分支永远不执行的死代码。
- `IDORReadProbe` 用归一化后的 1 对 2（原来会拿空串对 1）；`IDORAccessProbe` 两个身份都访问
  默认对象 1（原来都访问空串，空值入口返回 200 同内容时会误确认）。
- 覆盖：空参基线 1→2 出候选、pairwise 降级（含双方非 200 拒绝）、非空参旧口径、
  两个探针的请求参数序列。

### 三、LFI 统一判定 + 通用特征（`contracts/verdict.py` + `detector/lfi.py` + `attacker/attacks/lfi_probe.py`）

- `verdict.py` 新增 `LFI_GENERIC_INDICATORS`（`root:x:0:0:`、`[extensions]`、`boot loader`、
  `for 16-bit app support`、`volume serial number`）、`LFI_FLAG_PATTERN`
  （`flag/ctf/htb/thm/picoctf{...}`，4–128 字符）、`LfiVerdict` 与 `lfi_content_verdict()`：
  清单声明标记 → 系统/配置文件特征 → 标记类返回兜底；比较前经 `residual_text`
  反转义/折叠空白/剔除回显载荷，大小写不敏感。
- 标记类返回命中后返回 `needs_baseline=True`，由调用方补一次未注入基线；标记在基线中已存在
  则不算证据（避免正常页面自带 `flag{...}` 文案误报）。
- `LFIDetector` 改名 `lfi_traversal_v2`，优先读 `target.lfi_markers`；声明标记与通用特征**叠加**；
  候选补 `endpoint_params`（原先缺失，审批后攻击会退回目标根参数）。
- `lfi_traversal_probe` / `lfi_sensitive_file_probe` 共用 `lfi_content_verdict`（原来只认口令
  文件行，标记类候选会在审批后判 INCONCLUSIVE）；命中标记类返回时追加一次未注入基线对照。
- 未把方案文档里的 `wvlfi:` 占位符写进代码（编造标记，不是真实样本特征）。

### 四、清单旁路标注 `lfi_markers` 全链路（迁移 v8）

- `catalog/importer.py`：`CatalogSample` 新增可选 `lfi_markers`（样本自带字段也接受）；新增
  `parse_lfi_markers()`（`{"samples": {sample_id: [标记]}}` 或顶层映射）与
  `CatalogBundle.with_lfi_markers()`（引用不存在样本编号报 `CatalogError`）。
- `catalog/service.py`：整批标记并集写入 `targets.lfi_markers`（迁移 v8 新增列，默认 `'[]'`）；
  导入结果返回 `lfi_markers`。
- 传递：`TargetRegistration.lfi_markers` → `DetectorEngine`（写入 `HttpSpec.lfi_markers` 元数据，
  传输层不发送）→ `LFIDetector`；扫描与中危审批执行时的 `_attack_base(target, candidate)`
  同样带标记 → LFI 探针。
- 入口：`import-catalog --lfi-markers <file>`；`POST /api/catalog/import` 可选 `lfi_markers`。
  **不改第三方 `sample_catalog.json` 本体**（在 `checksums.sha256` 内且要求零泄密）。
- 覆盖：标注解析与非法/未知样本拒绝、落库与回读、HTTP 导入、v7→v8 迁移、标记经引擎与
  `_attack_base` 透传。

### 五、本轮未做 / 待外部条件

- 未对 `127.0.0.1:19001` 练习靶场实机复跑 PRAC-001–008：可运行件不在手边，PRAC-001/002
  是否确认、LFI 样本真实标记形态待靶场就绪后验证；`flag{...}` 正则只是保守兜底。
- 前端未加"旁路标注文件"选择框（API / CLI 已支持）；改动未提交 git。

## v1.1.8（2026-12-21）：第三方公开清单导入 + 批次授权（跨组对照前置）

> 基准：v1.1.7（commit `d0d6dee`）。起因是第三方 12-21 下发
> `formal-testbed-v1.0.0-public-pack.zip`（练习集 8 条 / 正式集 40 条，公开清单与封存回执，
> 不含真值与靶场源码）。原平台的登记单位是"一个目标 + 手填参数"，按实验口径
> **2 组 × 40 样本 × 3 轮 = 240 次运行**，逐条手抄 + 逐条审批不可执行，故本轮只补
> "清单→目标"这条通道，不改任何已冻结的检测/指标口径。
> 实测（2026-12-21，Python 3.10.10 / Windows，venv）：`python -m pytest -q` →
> **439 passed, 1 skipped, 0 failed**（新增 `tests/test_catalog_import.py` 21 条）；
> `frontend: npm run build` 通过（42 modules）。
> **未提交、未推送**：本轮改动仍在工作区，等口径确认后一并提交。

### 一、清单解析与校验（`webvuln/catalog/importer.py`）

- 三层校验，任一不通过直接 `CatalogError` 并带上具体原因：
  1. 结构：`samples` 必须非空、`sample_count` 与实际条数一致（截断/改过的副本当场拒绝）；
  2. 授权：`base_url` 主机必须落在 `allowed_hosts`；方法只允许书面授权里的
     `GET/HEAD/OPTIONS/POST`；路径必须 `/` 开头且不带主机；
  3. 唯一性：`sample_id` 与 `(method, path)` 都不重复（重复会让样本级结论回指不到编号）。
- 凭据独立入口 `parse_credentials()`：只接受"账号 → 请求头字典"，不接受用户名密码
  （平台不做登录，只重放会话，少存一份要保护的东西）。
- `verify_checksum_dir()`：按清单目录里的 `checksums.sha256` 逐项核对，用于导入前
  证明"收到的样本目录没被改过"。

### 二、导入落库与目标映射（`webvuln/catalog/service.py` + 迁移 v7）

- 一份清单 → **一个目标**（`targets.url` 唯一，40 条样本同属一个 origin）+
  **一条批次记录**（`catalog_imports`），样本级信息（编号/参数名/是否需登录/角色）存批次行。
- 角色映射：清单 `user_std` → 身份 A、`user_mgr` → 身份 B（越权判定需要两个身份）；
  未注入令牌时返回 `warnings`，并明说"登录态样本只能匿名探测、越权结论最高为疑似"。
- 迁移 v7：`targets.catalog_batch_id`、`approvals.batch_id`、`catalog_imports` 表。
  旧库升级后所有既有目标 `catalog_batch_id` 为空，行为与 v1.1.7 完全一致。
- 重复导入同一 origin 时报错并**指向已有批次号**（含模式、版本、是否已批准），
  不让人对着"目标已存在"猜。

### 三、批次授权（一次批 40 条，门槛一条不松）

- `POST /api/catalog/{batch_id}/approve`、`webvuln catalog approve-catalog`：
  一次授权覆盖整批；每条审批仍单独写入 `approvals` 并带同一 `batch_id`，
  批量不等于"只留一条总记录"。
- 三条既有门槛原样保留：提交人 ≠ 审批人（双人审批）、内网/回环目标须审批时显式
  `allow_private`、审批必须填写理由。同一批次不可重复批准。

### 四、扫描面 = 登记样本（不再交给爬虫）

- `ScanService.run_scan(..., sample_ids=[...])`：一次运行只打指定样本，
  证据链新增 `catalog_scope`（批次号、样本编号、路径、参数）。
- `EgressGateway.check_and_resolve()` 对导入目标收紧为**白名单等值**：
  只放行清单登记的接口路径与 `registered_probes`。此前 `_in_scope` 是前缀语义，
  `/ping` 会把 `/ping/.env` 一并放进来——那已越出对方"仅已登记路径/参数"的书面授权。
  实测（`test_scan_uses_catalog_sample_instead_of_crawler`）：整轮扫描的请求路径
  集合严格等于 `{"/ping"}`，配置探测类子路径全部被出口层拦下。

### 五、界面与命令

- 前端 `Targets.vue`：新增"导入第三方公开清单"面板（选文件/粘贴 JSON、凭据 JSON、
  警告提示）与"清单批次"表（批准整批）；`Scans.vue` 对批次目标显示样本编号输入框。
- CLI：`import-catalog --file ... [--credentials ...]`、`approve-catalog --batch ... --reason ...`、
  `list-catalog`；`scan --sample S001` 按样本运行。
- `scripts/catalog_practice_demo.py`：拿第三方真实的练习清单跑
  "校验 → 解析 → 导入 → 批次授权 → 单样本扫描面"全链路（离线，不发包），
  可直接作为实验记录附件复跑。

### 六、本轮明确未做（等外部条件）

- `NO_PROXY` 强制绕过：第三方点名 B 组终端存在动态代理可能截走 `127.0.0.1`，
  尚未在启动层固化（需现场确认是否真有代理变量，避免盲目改环境）；
- 匿名结果导出（`public_id` / `repeat` / `external_status` 三字段）与逐次恢复对接待第三方
  可运行靶场包；演练记录编号规则已定，尚未产出记录。

## v1.1.6（2026-12-20）：按 A 组代码审核意见修订（第 2/3/4/5/6/7 条）

> 基准：v1.1.5（commit `ae6b919`）。本轮只改被审出的缺陷，不改任何对外承诺的数值口径
> （超时 30s、重试 2 次、退避 2s→4s、1024 Token、50 请求、10 轮、300s 全部保持）。
> A 组审核意见第 1 条（`reject` 决策一律映射 `NOT_CONFIRMED`、且允许签署）涉及对外释义，
> **待 A 组书面确认口径后再动**，本轮未改。
> 实测（2026-12-20，Python 3.10.10 / Windows，venv）：`python -m pytest -q` →
> **402 passed, 1 skipped, 0 failed**（41 个测试文件 / 403 用例，新增 `tests/test_audit_v116.py` 9 条）；
> `lab-eval --out <dir> --with-crypto`：TP=5 / FP=0 / FN=0 / TN=10、`expected_match=true`、
> `record_count=33`、`encrypted_records=33/33`、签名验签通过——与 v1.1.5 一致，本轮未改动检测与指标口径。

### 一、预算异常不再被吞（第 2 条）

- `webvuln/discovery/crawler.py`：`gateway.send` 处新增 `except BudgetExceeded: raise`，
  排在通用 `except Exception: continue` 之前。发现阶段同样计入每样本 50 次上限，
  超限是"该样本不能继续跑"，不是"这一页打不开"；此前会被吞成跳过，扫描带着超限预算继续。

### 二、轮次上限由编排层兜底（第 3 条）

- `webvuln/contracts/budget.py`：新增非抽象 `rounds_used()` 与 `assert_round_available()`；
- `webvuln/budget.py`：`BudgetGuard` 实现两者（`assert_round_available` 只预检不记账）；
- `webvuln/application/scan_service.py`：每个候选下发决策前 `_assert_round_available()`
  预检（上限已满时连一次模型调用都不发出）；决策后 `_ensure_round_accounted()`
  判断 Agent 是否已记账，未记账则补记一次并强制上限。
  **Agent 自己记账时不会重复计数**（`test_round_limit_not_double_counted_when_agent_accounts`
  断言 2 个候选 = 2 轮，不是 4 轮）。

### 三、审批时预算用尽 → 候选落 INCOMPLETE + 路由 409（第 4 条）

- `scan_service.execute_approved()`：批准分支用 `try/except BudgetExceeded` 包住
  `_check_time("审批后执行")` 与攻击执行；异常时写 `budget_exceeded` 证据、
  候选结论落 `INCOMPLETE`（`decided_by=system:budget`）再上抛——不再出现"500 + 候选永远卡 pending"。
- `webvuln/web/routers/approvals.py`：新增 `except BudgetExceeded` → `409`，
  理由随响应返回；鉴权/参数错误仍为 403/400。

### 四、回执 §4 重试口径与实现对齐（第 5 条）

- `review/跨组对照实验-回执-2026-12-16.md` §4：把"最多 1 次重试（共 2 次尝试）"改为
  **"最多 2 次重试（共 3 次尝试）"**，与"2 秒 → 4 秒"退避序列、`Settings.llm_max_retries=2`
  及 README/CHANGES 一致；并注明此修订**需 A 组书面确认**（若坚持 1 次重试，退避须改为仅一次 2 秒）。

### 五、覆盖度单列（第 6 条）

- `evaluation_service.py`：构造参数新增 `vuln_scope`；`per_sample` 每条加 `in_scope`；
  `metrics` 新增 `COVERAGE`（范围、范围内数、范围外数、范围外样本 ID）与
  `IN_SCOPE_METRICS`（只看范围内的同套指标）。**混淆矩阵口径不变**：范围外样本仍计入 FN/TN。
- `bootstrap.py`：把同一份 `vuln_scope` 传给 `EvaluationService`（与检测引擎/报告同源）。
- `report/reporter.py`：`MEASURED_METRICS` 增加 `COVERAGE`，指标行在范围外非 0 时追加"范围外=N"。

### 六、正式 50 上限下的端到端覆盖（第 7 条）

- 通用夹具的上限放宽（200）保留——它服务的是"流水线/评测"类用例的原始目的；
- 新增 `tests/test_audit_v116.py`（9 条）：其中
  `test_end_to_end_scan_never_exceeds_formal_50_request_cap` 用**默认 50** 跑完整流水线，
  断言不崩、不超发、停则留痕。
- **实测暴露的真实边界**：全量检测器在 2 参数页面上探测请求即达 50 次上限，
  50 上限下这类页面往往在"决策阶段之前"就停样本（`stopped_budget`，`candidates=0`）。
  这不是本轮改动引入的，但说明正式实验布置样本时需按"每样本检测开销"配置页面参数数量，
  否则会以"未完成"计入评测。已在 CHANGES 记明，供 A 组核对样本设计时参考。

### 七、附：锚点原子替换的 Windows 重试（非审核项，测试稳定性）

- `webvuln/evidence/anchor.py`：`temp.replace(path)` 包一层最多 6 次、间隔 20–120ms 的
  `PermissionError` 重试。Windows 上目标是 MoveFileEx(REPLACE_EXISTING)，被杀软/索引器
  瞬时持有会报 WinError 5；本模块读写全走 `with`/`read_text`，不持有句柄，属环境抖动。
  重试耗尽仍原样抛出，**不降级为"先删后写"**（那会破坏原子性、让锚点出现空窗）。
  触发原因：v1.1.6 全量测试连续两次各有一条 `evidence.anchor` 用例因该 WinError 失败，
  单跑与重跑均通过，故按环境抖动处理。
## v1.1.7（2026-12-20）：账号与登录界面完善（登录页 / 自助注册 / 用户管理 / 会话提示）

> 基准：v1.1.6（commit `db72f46`）。目标：补齐"有登录接口、缺界面与账号管理"的缺口：
> 登录页体验、自助注册（注册即可用，默认提交人）、管理员用户管理页、会话过期前提示。
> 线上约定：无邮件服务 → 不提供"忘记密码/自助改密"，密码只能由管理员重置；
> 会话继续用 localStorage + JWT（8h，`WEBVULN_JWT_TTL`），不改认证机制。
> 实测：`python -m pytest -q` → **418 passed, 1 skipped, 0 failed**（42 个测试文件 / 419 用例）；
> `cd frontend && npm run build` → 成功（42 modules，dist JS 137.14 kB / CSS 6.74 kB）；
> 版本号 `app_version` 升至 `1.1.7`。

### 一、后端接口（`webvuln/web/routers/auth.py` / `webvuln/web/security.py` / `config.py`）

- **自助注册 `POST /api/auth/register`**（公开，201）：固定创建 `submitter`；用户名校验
  （去首尾空白、非空、≤32 字符、不含空白/控制字符/斜杠）；密码 ≥6 位；重名 409。
  防刷复用登录守卫：按 IP 15 分钟窗口 5 次尝试（成功也计入，先记账再创建），第 6 次起 429
  并带 `Retry-After`；尝试以哨兵用户名 `__register__:<ip>` 写入 `login_attempts`，不影响
  正常账号登录计数。输入校验失败不占配额。
- **开关 `WEBVULN_ALLOW_REGISTRATION`**（`Settings.allow_registration`，默认 `True`）：
  显式 `0/false/no/off` 关闭，接口返回 403；`true/1/yes/空串` 视为开放。
- **用户管理（均 `require_role(admin)`）**：
  - `GET /api/auth/users`：列表仅返回 `username / role / created_at`（绝不带 `password_hash`
    与 `token_version`）；`UserService.list_users()` 新增。
  - `PATCH /api/auth/users/{username}`：改角色；不能改自己（400）；不能把最后一名管理员降级（400）。
  - `POST /api/auth/users/{username}/reset-password`：管理员重置密码（≥6 位）；重置自己同样
    使当前令牌失效。
  - `DELETE /api/auth/users/{username}`：不能删自己、不能删最后一名管理员。
  - `UserService.count_admins()` 新增；改角色/重置密码/删除沿用既有 `token_version` 自增，
    旧令牌立即 401。
- `POST /api/auth/users`（管理员新建）保留不变。
- CORS 白名单启用时 `allow_methods` 增加 `PATCH`、`DELETE`（`webvuln/web/app.py`）。
- 路由不写 SQL（沿用 `tests/test_architecture.py::test_web_routers_hold_no_sql`）。

### 二、前端（`frontend/src/`）

- **`auth.js`（新）**：会话存取（token/username/role，改密/退出只清这三项而不再 `localStorage.clear()`）、
  角色中文映射、从 JWT `exp` 计算 `secondsUntilExpiry()`（令牌本地即可判断过期）。
- **`api.js`**：公共接口支持 `{ auth: false }`——登录/注册返回的 401 是业务结果，不再被统一
  改写成"登录已过期"（原实现登录失败时页面显示的正是"登录已过期，请重新登录"）；
  错误对象带 `status` 便于区分 401/403/409/429；新增 `get / patch / del`。
- **`views/Login.vue`**：重做——品牌头/盾牌图标、空值校验、表单回车提交、密码显隐切换、
  提交中禁用按钮、401 显示后端"用户名或密码错误"、429 解析秒数做倒计时禁用、聚焦管理；
  `?expired=1` / `?reset=1` / `?registered=1(&u=)` 分别提示；"立即注册"入口。
- **`views/Register.vue`（新，`/register`）**：校验与服务端一致（用户名规则、密码 ≥6、两次一致），
  成功回登录页并预填用户名；403（关闭自助注册）/409（重名）/429（限流倒计时）展示后端 `detail`。
- **`views/Users.vue`（新，`/users`，仅 admin）**：新建用户（用户名/初始密码/角色）、用户列表、
  行内改角色（确认后保存）、重置密码（行内输入框，重置自己后清会话回登录页并提示）、删除（确认）；
  自己行的改角色/删除按钮禁用并说明原因；后端 403/400 兜底时展示 `detail`。
- **`views/App.vue`**：导航新增"用户管理"（仅 admin）；顶栏显示"用户名（角色中文）"；
  退出增加确认；按 `exp` 在过期前 5 分钟显示提醒横幅（含"立即重新登录"），到点自动清会话
  并跳 `/login?expired=1`；每 15 秒检查一次；共用登录/注册版式样式。
- **`main.js`**：新增 `/register`、`/users`（`meta.adminOnly`）路由；守卫：未登录/令牌已过期
  一律去登录页（过期带 `expired=1`），已登录访问登录/注册页回 `/scans`，非 admin 访问
  `/users` 回 `/scans`。

### 三、测试（`tests/test_auth_accounts.py`，16 用例）

- 注册：默认 submitter 可登录且不能访问管理接口；用户名去空白与重名 409；7 类非法输入 400
  且不占配额；5 次后第 6 次 429（带 `Retry-After`）且不影响正常登录；开关关闭 403；
  `WEBVULN_ALLOW_REGISTRATION` 环境变量各取值解析。
- 用户列表：未认证 401、submitter/approver 403、admin 200、字段仅三项且不含密码散列。
- 改角色：成功且旧令牌立即 401、重新登录角色以库为准；不能改自己 400；目标不存在 404、
  非管理员 403、非法角色 422。
- 重置密码：成功且旧令牌 401、旧密码失效新密码可登录；短密码 400、不存在 404、非管理员 403；
  管理员重置自己后当前令牌 401、新密码可登录。
- 删除：成功且旧令牌 401、无法再登录、可重新注册同名；不能删自己 400、不存在 404、
  非管理员 403、未认证 401。
- 管理员建号保留：新建 approver 可登录、重名 400、非管理员 403；`count_admins()` 随改角色/删除变化。

### 四、已知边界（如实记录）

- 无邮件服务，未做"忘记密码/邮箱验证/自助改密"，忘记密码仅管理员重置（按要求）；
- 自助注册按 IP 限流，注册成功也计入配额（同一 IP 15 分钟最多 5 个新账号）；共享出口 IP
  的多人场景可由管理员直接建号或调 `WEBVULN_LOGIN_MAX_FAILURES` / `WEBVULN_LOGIN_LOCKOUT_SECONDS`；
- 令牌仍存 `localStorage`（既有约定），存在 XSS 读取风险；未改为 HttpOnly Cookie，未做滑动续期；
- 用户管理未做分页（账号量小）、未做操作审计表（改角色/重置/删除仅体现在 `token_version`
  与 `login_attempts` 的注册记录中）；
- 管理员通过 CLI 创建的账号若含空白/斜杠，管理页的 URL 编码可处理，但自助注册名称规则不适用于其。

## v1.1.5（2026-12-19）：补齐回执 v3.1 承诺（LLM 四条款 + 规则 v3.0 预算/四态/统计/范围开关）

> 基准：v1.1.4（commit `d8ec51d`）+ 回执《关于〈跨组对照实验规则 v3.0〉的 B 组第二轮回执（合并稿 v3.1）》。
> 目标：把回执承诺但代码未实现的部分一次补齐，形成可当冻结版交换哈希的版本。
> 实测：`python -m pytest -q` → **393 passed, 1 skipped, 0 failed**（Python 3.13.12 / Windows，
> 40 个测试文件 / 394 用例；1 skipped 为 scipy 未安装时跳过的可选交叉校验）；
> `lab-eval --out <dir> --with-crypto`：TP=5 / FP=0 / FN=0 / TN=10，`expected_match=true`，
> `record_count=33`、`encrypted_records=33/33`、签名验签通过，F1=100%、特异度=100%、
> 完成率=100%，Recall 95% CI [56.55%, 100%]；
> `sim-demo --out <dir>`：auto_executed=2、status=finished，findings=2。
> 命令：`python -m pytest -q`、`python -m webvuln.cli lab-eval --out <dir> --with-crypto`、
> `python -m webvuln.cli sim-demo --out <dir>`。

### 一、LLM 四条款（回执 §4 / 规则 §6）

- **3 次尝试 · 2s→4s**：`Settings.llm_max_retries` 默认 2（总尝试 3 次）、
  `llm_retry_backoff_seconds` 默认 2（`2.0 * 2**attempt` → 等待 2s、4s）；
  `openai_llm` 每次失败尝试写一条调用记录，`attempt` 从 1 递增。
- **单次输出上限 1024 Token**：请求体新增 `max_tokens=1024`；响应 `finish_reason=length`
  按截断判为不合规输出，直接抛 `LLMProviderError`（不重试），调用记录 `status=invalid_output`。
- **剩余墙钟不足 30 秒不重试**：`complete_with_deadline(prompt, deadline)` 在发起前/重试前检查
  剩余时间；不足 30s（`llm_min_retry_remaining_seconds`）抛 `LLMTimeBudgetError`（`LLMProviderError`
  子类），当场中止；单次 socket 超时取 `min(30, remaining)`；剩余已耗尽时不发任何请求。
- **调用留痕 `llm_call`**：`OpenAICompatibleLLM.call_log` / `drain_calls()` 记录
  `model / attempt / prompt_tokens / completion_tokens / latency_ms / cache_hit / status`；
  编排层每次决策后（含缓存命中 `status=cache_hit, attempt=0`）写成 `llm_call` 证据事件。

### 二、模型失败语义：中止当前样本记 INCOMPLETE，不再降级规则 Agent（回执 §4、§5 / 规则 §4.2）

- `ResilientLLMAgent` 删除 `_fallback` 与规则 Agent 兜底；模型不可用/额度不足/超时中止/输出不合规/
  未预期异常统一抛 `DecisionIncompleteError(reason, kind)`：
  `kind ∈ {model_failure, invalid_output, time_budget, unexpected}`；
  白名单缺该类函数单独抛 `NoMatchingFunctionError`（`AgentDecisionError` 子类）→ `kind=no_function`。
- `ScanService` 捕获 `DecisionIncompleteError`：当前候选结论落 `INCOMPLETE`（`decided_by=agent:llm-incomplete`），
  写 `candidate_incomplete` 与 `scan_incomplete` 证据（保留已执行步骤、中止原因、未处理候选数），
  **立即停止当前样本**、不再对后续候选调用模型；扫描状态新增 `incomplete`，
  评测层把该状态与 `stopped_budget`/`failed` 同等视为"流程未走完"——
  未匹配到结论的真值样本也记 `INCOMPLETE`（而不是被误记为未确认）。
- 规则 Agent 路径保留：无匹配白名单函数 → 候选 `INCOMPLETE`（`decided_by=agent:suspended`）。
- 规则 Agent 作为**独立对照**保留（`agent_mode=rule`），不参与 LLM 主对照的失败降级。

### 三、决策项 `reject`（不验证）

- 新增 `REJECT_FUNCTION = "reject"`；LLM 输出 `{"function_name":"reject", ...}`（提示词已列出该选项）
  或选择白名单外函数的仍判失败，只有显式 `reject` 才合法。
- 命中 reject：不执行攻击、不消耗攻击请求，`decisions` 记录 `function_name=reject`，结论落
  `REJECTED`（对外映射 `NOT_CONFIRMED`，来源 `agent:<source>-reject`），结果计数新增 `rejected`。

### 四、预算重构（规则 §4.1 / §4.2）

- **全阶段 HTTP 计数**：`EgressGateway.send()`（检测/发现探测）与 `send_attack()` 共用
  `budget.charge_request()`，统一在唯一出口记账；`DetectorEngine` 捕获 `BudgetExceeded` 直接上抛，
  不再当作检测器故障吞掉。
- **按样本（扫描）隔离**：`BudgetGuard` 新增 `_ScanBudget`（请求、轮次、暂停、人工耗时各自成桶）；
  `contextvars.ContextVar current_scan_id` 让全局出口按当前扫描归属；未登记扫描时退回旧按目标口径
  以兼容独立出口单测；被拦在出口的请求不计数（`requests_used` 只统计真正发出的请求）。
- **决策次数按实际模型调用计**：`LLMAgent.decide` 在真正调用模型前 `check_round`（缓存命中在
  `ResilientLLMAgent` 提前返回，不计）；`RuleAgent` 一轮决策计 1 次。
- **审批暂停计时**：中危候选进入人工审批时 `pause_scan()`；`execute_approved()` 中
  `resume_scan()` 把暂停时长补回截止时刻，并把 decision→审批时间差记入
  `approval_wait_seconds`，`approval` 证据附 `manual_wait_seconds`；同一扫描仍有待审批则继续暂停。
- 超限处理统一为**停止该样本**：状态 `stopped_budget`、留 `budget_exceeded` 证据
  （含 `snapshot`：`requests_used / rounds_used / paused_seconds / approval_wait_seconds`），
  不再把 `BudgetExceeded` 抛成整次请求失败。

### 五、范围开关 `WEBVULN_VULN_SCOPE`

- `Settings.vuln_scope` 默认空（全量）；`vuln_scope_types()` 逗号分隔、小写去空白、保序去重；
  组合根对照 `VulnType` 校验，未知类型 raise `ValueError`（装配期失败）；
  正式实验设 `sqli,lfi,idor,config`。
- `DetectorEngine(allowed_types=...)` 跳过 `vuln_types` 无交集的检测器（不耗预算）；
  `ScanService` 再按范围过滤一层候选；`scan_start` 证据与报告摘要/文本均输出生效范围。

### 六、外部四态、评测与统计（规则 §7 / §8）

- `CandidateState.INCOMPLETE`；`ExternalStatus` 与 `external_status_of()`：
  CONFIRMED+conditional → INCONCLUSIVE；CONFIRMED → CONFIRMED；SUSPECTED/INCONCLUSIVE → INCONCLUSIVE；
  INCOMPLETE/无结论 → INCOMPLETE；REJECTED → NOT_CONFIRMED。
- `application/statistics.py`（纯 Python，无新增依赖）：`wilson_interval`（95% CI，分母 0 返回 None）、
  `mcnemar_exact`（双侧精确二项，n=0 时 p=1.0）、`mcnemar_from_pairs`、
  `aggregate_external_status`（三次重复取众数，平票保守序 INCOMPLETE > INCONCLUSIVE > NOT_CONFIRMED > CONFIRMED）。
- `EvaluationService.evaluate()` 重写为逐样本四态口径：输出 `per_sample`、四态计数与比例、
  F1 / SPECIFICITY / COMPLETION、四项比例指标的 Wilson CI（`PRECISION_CI` 等）、
  `by_category`（按 `vuln_type` 分组同套指标），保留旧字段并对 `unmatched_confirmed` 单列；
  3 次重复聚合 `evaluate_repeats()`；配对 McNemar `compare()`。
- 报告：finding 新增 `external_status` 列；摘要新增 `vuln_scope`、生效范围行与新指标行
  （召回率 CI、F1、特异度、完成率、未完成），`MEASURED_METRICS` 同步扩充。

### 七、白名单扩充：4 类各 ≥2 个攻击函数

- `sqli_error_probe`（LOW，1 次只读 GET，报错特征判定，与检测器共用 `error_keyword_verdict`）；
- `lfi_sensitive_file_probe`（MEDIUM，1 次只读 GET，`../../../../etc/shadow` + 口令文件特征）；
- `idor_access_probe`（LOW，原身份 1 次 + 第二身份重放 2 次；无 B 身份/请求失败/不稳定 → 疑似，
  B 401/403 或拒绝措辞 → 不命中，B 200 且与原身份逐字节一致 → 命中）；
- `config_directory_listing_probe`（LOW，1 次只读 GET 候选父目录，200 且命中 `Index of /` 等特征）。

### 八、已知边界（如实记录）

- 默认全量检测器在单参数上检测阶段约 46 次 HTTP 请求，叠加验证攻击会超过正式实验的 50 次上限——
  这正是规则"全阶段计入、达到上限即停止该样本"的预期结果，正式实验须设 `WEBVULN_VULN_SCOPE=sqli,lfi,idor,config`
  （单参数约 24 次检测 + 验证，实测 ≤50）；离线靶场 `lab-eval`（5 类 × 5 参数、约 214 次请求）
  在 `lab/runner.py` 中显式放宽到 400 次，仅作回归基准。
- `lab/target.py` 与真值表仍把 `/.git/HEAD` 归为 `config`（范围开关开启后它属于 `config`，不受影响）。
- `evaluate_repeats()` / `compare()` 每次调用都会写 `evaluation_runs` 记录（与既有 `evaluate()` 一致）。
- 回执 v3.1 §4 表格"最多 1 次重试 / 最多 2 次尝试"与"2 秒→4 秒"存在文字矛盾；按用户确认口径实现为
  **最多 3 次尝试（2 次自动重试）、等待 2s 再 4s**（`max_retries=2`），回执文字需同步修订。

## v1.1.4（2026-12-16）：安全审计 10 条整改 + 2 条代码质量遗留

> 基准：`Web--main (2).zip`（安全审计 10 条 + 审查遗留 `protection.py` 风格、`test_lab_end_to_end.py:70` 写死断言）。
> 实测：`367 passed, 0 skipped, 0 xfailed`（Python 3.13.14 / Windows，改动前 318 passed）；
> `lab-eval --with-crypto`：TP=5 / FP=0 / FN=0 / TN=10，`record_count=33`、
> `encrypted_records=33/33`、签名 5 条验签通过；
> `sim-demo`：findings=2、CONFIRMED=2、TP/FP 保持"未度量"（无真值集）。
> 命令：`python -m pytest -q`、`python -m webvuln.cli lab-eval --out <dir> --with-crypto`、
> `python -m webvuln.cli sim-demo --out <dir>`。

### 一、高优先级安全（4 条）

- **JWT 默认密钥可伪造管理员（第 1 条）**：`INSECURE_JWT_SECRETS` 补入
  `please-change-me` / `please-change-me-in-production` / `changeme`；`docker-compose.yml`
  不再写死任何密钥，四类密钥改为 `${VAR:?}` 必填占位，缺失时 `docker compose up` 直接报错。
  新增 `scripts/gen_keys.py` 一次生成四类随机密钥（输出 `.env` 兼容格式，不落库）。
- **302 跳转绕过 SSRF（第 2 条）**：`RequestsTransport.send()` 显式 `allow_redirects=False`；
  3xx 原样作为 `ResponseSnapshot` 返回（开放重定向检测本就需要读 `Location`），
  传输层不再替调用方跟随未经过出口层校验的新地址。真实 HTTP 服务回环测试钉住。
- **LLM 通道绕过出口网关（第 3 条）**：`agent/openai_llm.py` 新增 `validate_llm_base_url()`
  （仅 https、禁止 URL 内嵌凭证、解析主机**任一** IP 属于内网/保留/CGNAT 即拒绝），
  每次 `complete()` 前重新解析；改用自建 opener：禁止跟随 3xx、`ProxyHandler({})`
  关闭环境代理。判定口径抽到 `contracts/netpolicy.py` 与出口网关共用。
  `tests/test_architecture.py` 把 `agent` 层纳入 FORBIDDEN，并加源码守卫禁止退回裸 `urlopen`。
- **默认部署静默不加密/不签名（第 4 条）**：`Settings.validate_protection()` 在 Web 入口
  fail-closed——缺 `WEBVULN_EVIDENCE_MASTER_KEYS` 或 `WEBVULN_SIGNING_PRIVATE_KEY` 直接
  拒绝启动；`conftest` 测试容器同步配齐密钥；compose 占位同上。README 的安全声明
  改为"须显式配置密钥后才启用"。

### 二、中优先级安全（6 条）

- **ttl=0 关不掉缓存（第 5 条）**：`SQLiteDecisionCache.get/put` 对 `ttl<=0` 直接判未命中/
  不写行，不再依赖时间差比较，消除"同一时钟刻度 `0 > 0 == False` 即命中"的边界缺陷。
- **API Key 明文入库 + 配置全员可读（第 6 条）**：`llm_config` 新增 `api_key_ciphertext`
  列（v6 迁移），Key 经证据主密钥 AES-GCM 信封加密后落库，旧明文列永远只写空串；
  装配期 `migrate_legacy_api_key()` 把历史明文行加密迁移并清空明文列；无主密钥时
  **拒绝保存**非空 Key（不退回明文）；`GET/POST /api/llm-config`、`/api/llm-config/test`
  全部仅 `admin` 可访问（此前 GET 任意登录用户可读）。
- **登录无防爆破（第 7 条）**：新增 `LoginAttemptService` + `login_attempts` 审计表；
  窗口内失败达到 `WEBVULN_LOGIN_MAX_FAILURES`（默认 5）即锁定
  `WEBVULN_LOGIN_LOCKOUT_SECONDS`（默认 900s），同时按用户名与 用户名+IP 累计，
  超限返回 429 + `Retry-After`；成功/失败均落审计，成功重置失败计数；状态在库内，
  重启/多进程一致；不信任 `X-Forwarded-For`。
- **JWT 不可吊销、角色取自令牌（第 8 条）**：`users` 新增 `token_version`（v6 迁移）；
  签发写入 `ver`，`get_current_user` 每次请求查库：用户不存在 → 401、版本不匹配 → 401、
  **角色以库内值为准**；改密/改角色（`set_role`）/强制 `bump_token_version` 即吊销全部旧令牌。
  旧令牌无 `ver` 字段按 0 处理，升级后仍可用（兼容），直到被吊销或过期。
- **/api/health 未鉴权泄露元信息（第 9 条）**：公开探针只回 `{"status": "ok"}`；
  完整版本/证据 manifest/预算配置移至仅 admin 可读的 `/api/health/details`；
  CORS 去掉通配 `*`，默认不启用跨域，需跨域时用 `WEBVULN_CORS_ORIGINS` 显式白名单；
  `/docs`、`/openapi.json` 默认关闭，`WEBVULN_WEB_DOCS=1` 才开放。
- **内网判定漏 CGNAT（第 10 条）**：`contracts/netpolicy.is_restricted_ip()` 改为
  `not is_global` 兜底 + 显式 `100.64.0.0/10` 判定，并处理 IPv4-mapped IPv6
  （`::ffff:127.0.0.1` / `::ffff:100.64.0.1`）；`authz/egress.py` 改为复用同一函数。

### 三、代码质量遗留（2 条）

- `evidence/protection.py`：从 44 行逗号 import / 分号连写 / 单字母函数重写为与
  `signer.py`/`store.py` 同风格（模块 docstring、类型注解、分行 import、完整错误消息），
  信封加密行为（随机 nonce、DEK 包装、InvalidTag 处理）逐条保持；既有加密测试全绿。
- `tests/test_lab_end_to_end.py:70`：写死 `"TP=5"` / `"FN=0"` 改为读取 `EXPECTED['TP']` / `EXPECTED['FN']`。

### 四、已知边界（如实记录）

- 旧明文 Key 迁移只清空逻辑值；SQLite 数据文件的历史空闲页仍可能残留旧字节，
  对既有生产库建议迁移后执行 `VACUUM`（本项目不自动执行以免阻塞启动）。
- LLM Base URL 校验在解析与建连之间仍存在理论上的 DNS 重绑定窗口；已每次请求前
  重解析并禁止重定向/代理，彻底消除需在传输层复刻 `pinned_dns`（未做）。
- 登录锁定按用户名维度可被恶意者用来对已知账号做短时 DoS（默认 15 分钟），
  可通过 `WEBVULN_LOGIN_LOCKOUT_SECONDS` / `WEBVULN_LOGIN_MAX_FAILURES` 调整。
- 旧令牌兼容意味着升级不会强制全员重登；需要立即失效全部旧令牌时对应用户调用
  `bump_token_version`（或改密/改角色）。

## v1.1.3（2026-12-12）：反序列化改造 + 证据强度 + 缓存重写

> 基准：`Web--main-v1.1.2.zip`。实测：`318 passed, 0 skipped, 0 xfailed`
> （v1.1.2 为 `278 passed, 2 xfailed`；两条 xfail 都是这次真正修掉后转正的，
> 没有改断言凑绿）。`lab-eval` 仍为 `TP=5 / FP=0 / FN=0 / TN=10`，
> `sim-demo` 两条结论仍为 CONFIRMED。
> Java 序列化常量可用 `python scripts/gen_java_deser.py --check` 复验
> （需 JDK，脚本会用 `ObjectOutputStream` 重新生成并回环验证）。

### 一、反序列化：从"标记串"到"合法流 + 差分"

v1.1.2 在这里留了两条 `xfail`，原因是 `DeserDetector` 发的
`wvxss7k__reduce__` 不是任何语言的合法序列化格式，真实端点只会回「格式错误」。
这次把根因修掉，而不是继续标注：

- 新增 `webvuln/contracts/deser.py`：三种语言各一对载荷，**只差一处结构损坏**。

  | 语言 | 合法流 | 损坏变体 | 解析器的真实反应 |
  |---|---|---|---|
  | Python pickle（协议 0） | 只含字符串的 dict | 结尾 STOP 换成非法操作码 | `UnpicklingError: invalid load key` |
  | PHP serialize | `stdClass` + 一个属性 | 字符串声明长度 8→9 | `unserialize(): Error at offset ...` |
  | Java 序列化 | `java.util.HashMap` | 流魔数 `ACED0005`→`ACED0004` | `StreamCorruptedException: invalid stream header` |

  三对的线上形态都是 ASCII（pickle 用协议 0 文本协议、PHP 本来就是文本、
  Java 走 base64），长度逐对相同——排除"响应差异来自载荷长度差"这种无关解释。
- 新增 `verdict.deserialization_verdict`：合法流被解析 **且** 损坏流被拒才算命中，
  且必须重放逐字节一致。配套 `parse_error_hit` 只认解析器自己的异常短语，
  不收 `error` / `invalid` 这类泛化词（正常页面的表单校验里遍地都是）。
- 检测器与攻击函数改为调用同一个 `contracts/deser.probe_streams`（两阶段：
  先判定、命中后补重放），两边不再各写一份判据。
- **不构造 gadget**：`assert_data_only()` 在构造期递归校验对象图，只允许
  `SAFE_TYPES`（dict/list/str/int…）；站点侧 `_RestrictedUnpickler` 是同一约束的
  另一端。所以"检测器能不能 RCE"不再是赌注。
- 站点侧 `lab/deser_parsers.py` 新增三个受限解析器（严格 PHP 子集、Java 流子集、
  pickle 限制型），解析失败抛各自语言的真实异常文本。没有这三个"真报错"，
  损坏流的失败就只是站点自己编的一句 `bad request`，与载荷无关，判据不成立。

### 二、证据强度：不拿类型上限冒充本次证据

反序列化按类型是 CRITICAL（可反序列化通常等价 RCE），但通用扫描器能确认的只是
"端点在反序列化攻击者可控的字节"，有没有可用 gadget 取决于目标类路径。

- `schemas.EvidenceStrength`（`confirmed` / `conditional`）+ `FindingCandidate.evidence_strength`
  （默认 `confirmed`，既有检测器语义不变）；迁移 v5 落库。
- `severity_of(vuln_type, evidence_strength)`：只对登记在 `CONDITIONAL_SEVERITY`
  的类型降级（目前仅 `deser → HIGH`）。没登记的类型不因为新增这个维度被顺手改低。
- 仓储 `list` / `by_vuln_type` / `by_severity` 与报告（Markdown、HTML、严重度分布）
  全部按"类型 + 证据强度"取值，统计不再把这类候选计入 critical。

### 三、`agent/cache.py` 重写

一行式压缩（27 行、最长行 265 字符）展开为与 `llm_agent.py` 同风格的可读实现，
并把"吞掉所有异常"改成有口径的降级：

- 键的计算、TTL、`hits` 计数、`INSERT OR REPLACE` 语义逐条保持不变；
- 捕获收窄为 `(AgentDecisionError, LLMProviderError)` → 规则兜底；
- 其它未预期异常仍兜底（保持"LLM 永不阻断扫描"），但**标记为"未预期异常"**——
  这类异常意味着代码缺陷，无声吞掉会让"模型从不失败"成为假象；
- 降级原因写进 `AttackDecision.reason`，随决策落库、进报告，"为什么是规则给的"可查；
- 兜底结果**不写缓存**：缓存它等于把一次故障固定成 TTL 内的默认答案；
- `LLMProviderError` 上移到 `contracts/agent.py`（缓存层要据此降级，但不该依赖
  某个具体厂商适配器），`openai_llm` 保留同名导入。

### 四、已知限制（如实记录）

- **gadget 未验证**：结论止步于"端点反序列化攻击者字节"。要确认可利用性需要
  目标类路径上的具体类，通用扫描器无从得知；这也与本项目"探测不执行代码"的原则冲突。
- **Java 流子集**：站点侧解析器只支持单对象流（`TC_OBJECT/CLASSDESC/STRING/
  BLOCKDATA/ENDBLOCKDATA`），共享类描述符（`TC_REFERENCE`）会如实报"不支持"，
  而不是猜描述符继续读。探测载荷都是单对象，不影响判定。
- **缓存键含候选 id 与 created_at**：同一条候选被重复决策时命中，跨扫描不可复用
  （证据上下文已经变了）。这是 v1.1.2 就有的语义，本次不改，避免顺手改变命中率。
- `tests/` 中若干既有未用导入（`test_agent_context.py` 等）仍未动。

## v1.1.2（2026-12-12）：代码审查问题清单 15 条整改

> 基准：`Web--main (3).zip`（审查清单 15 条：严重 1 / 中等 5 / 低 9）。
> 实测：`278 passed, 2 xfailed, 0 skipped`（改动前 `232 passed, 1 skipped`）；
> `lab-eval` 仍为 `TP=5 / FP=0 / FN=0 / TN=10`、`expected_match=true`；
> `sim-demo` 闭环 `candidates=2 / auto_executed=2`，两条结论均为 CONFIRMED。
> 命令：`python -m pytest -q`、`python -m webvuln.cli lab-eval --out <dir>`、
> `python -m webvuln.cli sim-demo --out <dir>`（Python 3.13，Windows）。

这一版不加检测能力，只修"证据可信度"与"代码可维护性"。15 条按组归类如下。

### 一、循环论证（1.1 / 1.2 / 1.3 / 1.4 / 4.4，含唯一"严重"项）

五个测试设施都在按**检测器发出的载荷原文**分支返回预置响应
（`if "'1'='2" in q`、`if XSS_PROBE in joined`、`if q == XXE_PAYLOAD`）。
后果是"检测器命中"只证明"它找到了自己刚发出去的字符串"——项目自己在
`lab/target.py` 里已把该模式写成反面教材，测试层却一直没跟上。

- 新增 `webvuln/lab/semantic_site.py`：按参数声明语义的进程内站点
  （`sql` / `echo` / `path` / `object_ref` / `ssrf` / `xml` / `shell` /
  `template` / `jwt_none` / `redirect` / `deserialize`）。SQL 真进 SQLite、
  路径真过 `posixpath.normpath`、XML 真过 expat 并展开外部实体、模板真算表达式、
  JWT 真解声明、反序列化走白名单 `Unpickler`。不开 socket、不读本机文件、不随机。
- `tests/conftest.py` 的 `FakeVulnTransport` → `vulnerable_site()`（1.1）；
  `sim/mock_transport.py` 的 `MockTransport` → `SemanticSite` 子类（1.2）；
  `test_detector_judgment.py` 的 13 类 `_Gateway(fn)` 桩 → 语义站点（1.3）；
  `test_new_vuln_types.py` 的 8 类 `_VulnTransport` → 按参数分配语义的站点（1.4）；
  `test_evaluation.py` 的指标测试随之建立在语义站点上（4.4，文件未改，容器已换）。
- **断言一条未改**：断言是规格，被修的是站点模型。语义等价的载荷
  （`' AND 'a'='a'` 与 `' AND 1=1`、`{{7*7}}` 与 `{{2+3}}`）现在得到相同结论。

### 二、LLM 相关（2.1 / 3.1，外加一处证据链缺陷）

- **2.1 前后端默认值不一致**：后端默认 `api.openai.com/v1` + `gpt-4o-mini`，
  前端 ApiKey 页 placeholder 却写 DeepSeek——用户照界面填 Key、不填 Base URL，
  请求会静默发往 OpenAI（Key 与费用流向用户没看到过的厂商）。现统一为
  `https://api.deepseek.com/v1` + `deepseek-chat`，并新增
  `tests/test_llm_defaults_align.py`：直接解析 `ApiKey.vue` 的 placeholder 与
  后端默认值比对，两边再漂移就会红。
- **3.1 `openai_llm.py` 压缩风格 + 笼统重试**：重写为正常风格（类型注解、
  文档字符串、统一异常），并按状态码分流：`408/409/425/429/5xx` 与连接层错误
  可重试且**指数退避**（0.5s / 1s / 2s），其余 4xx 立即抛出并带上响应片段，
  200 但响应不合协议单独报"响应不合协议"。`max_retries` 语义不变（额外重试次数），
  构造参数顺序不变（既有装配点按位置传参）。新增 `tests/test_llm_provider.py`（16 条）。
- 附带修复：`config.load_settings()` 单密钥包装与 `ACTIVE_KEY_ID` 的读取顺序
  颠倒，两者同时设置时密钥被存到默认键名下 → 证据解密按新 id 找不到钥匙。
  由 `tests/test_config_env.py::test_single_master_key_uses_effective_active_key_id` 钉住。

### 三、伪逻辑与异常口径（3.2 / 3.3 / 4.3）

- **3.2 `load_settings`**：25 行 × 200 字符的压缩串（`_s(n,d)` / `_i(n,d)`）改为
  两张"环境变量 → 字段"表 + 两个带解释的取值函数。环境变量语义逐条等价，
  由 `tests/test_config_env.py`（16 条）固定，含"空串视为未设置""非法整数退回
  默认值""跨域开关只认显式真值"。
- **3.3 `egress._resolve_ip`**：`except ValueError: pass` 补注释并说明它是
  "是不是 IP 字面量"的类型判断，不是吞错。
- **4.3 检测器 `except Exception: continue`**（6 个文件 13 处）：收窄为
  `PROBE_FAILURES = (EgressDenied, TransportError)`。检测器自身的编程错误不再
  被当成"这个参数没发现漏洞"。兜底收敛到 `DetectorEngine` 唯一一处，并把异常
  记成 `detector_fault` 写进证据链，扫描结果增加 `detector_faults` 计数——
  "测过没发现"与"没能测"从此可区分。配套：`RequestsTransport` 把
  `requests.RequestException` 翻译成契约层 `TransportError`（检测器不许
  import requests，否则这条收窄一个都接不住）。

### 四、测试卫生（4.1 / 4.2 / 2.2 / 2.3 / 2.4 / 1.4 尾巴）

- **4.1** `pytest.skip("S3 不转义…")` 改为参数化排除：转义回显（S1/S2）断言不报，
  原样回显（S3）另立用例正面断言**必须报**——报告里不再永久挂一条 skip。
- **4.2** `ScriptedGateway(jitter=True)` 的 `random.randint` 改为语义站点的
  `dynamic_noise`（按请求序号生成确定性噪声），失败可 100% 重放。
- **2.2** `EXPECTED = {"TP": 5, "FP": 0, "FN": 0, "TN": 10}` 手填 → `TP/TN`
  由真值表算出（正/负样本条数），`FP/FN` 保留字面 0 并注明是设计声明；
  真值集扩容时不再需要手改期望。
- **2.3** 端到端报告断言里的 `"lab"` 改为读 `truth.BENCHMARK` 常量。
- **2.4** 离线 DNS 兜底 IP 提为命名常量并可用 `WEBVULN_TEST_PUBLIC_IP` 覆盖，
  写明"为什么必须是真实公网地址"（`is_private` 会把文档保留段判成内网）。
- **1.4** `_VulnTransport` 里 `if JWT_NONE_TOKEN and ...` 恒真死代码随桩一起删除，
  未使用的 `import pytest` 去掉。

### 五、本次**未**修（如实记录）

- **反序列化检测无法确认**：`DeserDetector` 发的是标记串（`wvxss7k__reduce__`），
  不是合法的 pickle / Java 序列化对象。语义站点如实回 400，因此这类载荷在真实
  端点上不可能命中——历史命中来自按标记串分支的桩。已在
  `tests/test_detector_judgment.py`、`tests/test_new_vuln_types.py` 用
  `xfail(strict=True)` 标注（2 条），并补
  `test_really_deserializable_payload_is_confirmed` 反证站点模型不是空壳。
  修法：让检测器构造对应语言的有效序列化对象 + gadget 白名单设计，属独立改造项。
- **同风格的压缩代码仍在**：`webvuln/agent/cache.py` 与
  `webvuln/agent/llm_agent.py` 有一模一样的一行式风格（不在本次 15 条内），
  建议单独一轮清理。
- **`tests/` 中若干既有未用导入**（`test_agent_context.py` 等）未动，避免扩大 diff。

> 版本号：`Settings.app_version` 由 `1.1.0` 同步为 `1.1.2`（v1.1.1 那次没跟上，
> 导致证据记录里的"运行版本"与变更清单差了一版）。证据记录带哪个版本，由
> `test_evidence_manifest` 断言"等于本次运行版本"，不写死具体数字。

## v1.1.1（2026-12-10）：可信度修复（D1–D7）

> 基准：`Web--main-v1.1.0.zip`。实测：`232 passed, 1 skipped`（新增 48 个判定
> 自测用例）；`lab-eval` 仍为 TP=5/FP=0/FN=0/TN=10，但越权那条现在走的是
> **双身份对照**而不是单身份猜测。

这一版不加检测能力，只修"结论不可信"的七处缺陷。共同特征是：测试全绿、
指标漂亮，但报告会给出错误答案。

### D1（高）验证攻击发往错误地址

`scan_service._execute_and_conclude` 固定用 `target.url + target.base_params`
构造攻击请求，候选自己的 `endpoint`/`parameter` 从未被使用。爬虫在
`/search?x=` 上发现的真实 XSS，验证时被发到站点首页，结论必然是"证据不足"。
内置靶场 5 个洞都在根路径上，所以靶场评测发现不了。

- `FindingCandidate` 增 `endpoint_params`（迁移 v4 落库，仓储边界解析 JSON）；
- 新增 `_attack_base()`：**用候选的端点和参数**构造攻击请求，旧候选（空参数）
  退回目标注册参数，行为兼容；
- 决策上下文改为携带候选的整组参数，Agent 看到的请求与真实发出的请求一致；
- 新增 `tests/test_subpage_and_idor.py::test_subpage_vulnerability_attack_goes_to_subpage`：
  起一个"洞在 `/search`"的站点，断言攻击请求的 URL 与参数都落在子页面上；
- 再增 `::test_subpage_attack_observed_by_server`：从**站点视角**复核。测试站点自己
  记录每条收到的请求（路径/参数/头），断言带攻击标记头的流量**全部**落在 `/search`、
  带的是候选参数 `x` 而非注册参数 `q`、且确实携带载荷。理由：上一条读的是平台自己的
  `attack_runs.request`，那是编排层构造的 spec，D1 的原始症状恰恰是"平台以为打对了、
  站点根本没收到"——只有两个视角都对上才算修好。
  检测阶段的探测包与攻击包用同一个金丝雀，无法按内容区分，因此由**测试**包装
  `send_attack` 注入标记头；没有把标记头做进产品（携带"我是攻击流量"的抬头会让
  WAF 一眼识别，反而削弱检测能力）。
  变异验证：把 `_attack_base` 换回"固定打根地址 + 注册参数"的旧实现，这两条测试
  分别报"验证攻击没有打到子页面"和"攻击请求打到了非候选路径 `['/']`"。

### D2（高）转义回显被当成"服务端解析了载荷"

`payload in body` 在站点做 HTML 转义后失效，而特征词（`file:///etc/passwd`、
`7*7`）仍留在转义后的回显里，于是安全站点被确认了 XXE 与 JWT。

- `verdict.py` 增 `_normalized()`（多轮 HTML 反转义 + 空白折叠）、
  `residual_text()`（先剔除回显再比对）、`evaluated_verdict()`（三步判定）；
- 特征词收紧：删 `groups=`、裸 `admin`、`rce`（`resource` 的子串）、载荷自带的
  `7*7` 与文件路径；SSTI 改用 `wvxss7k49`（标记与求值结果相连）；
- 全部检测器与攻击函数改用同一入口，`auth_config_probe` 的 JWT 分支修掉
  "算了 `reflected` 却没用"的断言错误；
- 新增 13 类检测器的"必中/不误报"矩阵，以及 S1–S3 三种安全站点形态
  （HTML 转义 / URL 编码 / 带换行缩进）的参数化用例。

### D3（高）越权检测没有身份概念

原判据是"换个 id 响应不同"，单身份下任何公开目录都会被报越权，且攻击函数
复用同一判定，把"疑似"写成"已确认"。

- 目标注册支持 A/B 两套凭证（`auth_headers_a/b`，迁移 v4）；凭证由**出口**注入，
  不进入 `HttpSpec`/证据链；
- 新增 `CandidateState.SUSPECTED`：不可签署、不计入 TP；
- IDOR 判定两层：对象性（换 id 内容变）+ 越权性（身份 B 读到同一对象且逐字节一致）；
  无 B 身份 → 最高 SUSPECTED；B 被拒/内容不同 → 不命中；
- `AttackResult.suspected` 把"疑似"传达到结论层；`identity_configured()` 防止
  "B 没配置却拿匿名请求和匿名请求比"的假阳性；
- 靶场加 `/account`（有归属校验）与 `X-Lab-User` 身份头，`lab-eval` 注册 alice/bob；
- 前端注册页增加两套凭证输入与 A/B 标识。

### D4（中）无真值集时指标自证

原实现 `TP=已确认数`、`FP=已排除数`，而全项目没有任何代码会写"已排除"，
于是 FP 恒为 0、误报被显示成 TP。

- 无评测运行：`TP/FP/FN/TN/PRECISION/RECALL` 一律 `None`（未度量）；
- 新增结论分布：`CONFIRMED / SUSPECTED / INCONCLUSIVE / REJECTED / PENDING`；
- MD/HTML/文本报告与前端全部改口径，`0` 与"未度量"不再混用。

### D5（中）联合/堆叠/时间型把"回显变长"当注入

- 联合/堆叠型改为与**等长惰性对照载荷**比较（长度相同，差异才可能来自 SQL 语义）；
- 时间型只看耗时（`timing_verdict`），探测与重放都要显著超过基线；
- 判定仍要求重放逐字节一致，与既有严格口径一致。

### D6（中）严重度与筛选/导出

- `severity_of(vuln_type)` 类型基线 + 状态修正（疑似/证据不足在展示上降一档）；
- `metrics.by_severity`、每条 findings/conclusion 带 `severity`；
- `Stats.vue` 增严重度环形图，13 类配色补全；`Scans.vue` 增结论/严重度/类型/关键字
  筛选、列排序、JSON 导出（复用 `/api/reports/{id}?format=json`）。

### D7（低）重复与死代码

- 删除 `server_side.py`/`template_deser.py`/`server_side_probe.py`/
  `auth_config_probe.py` 里重复的 import 与重复判断；
- 删除 `agent/select.py` 中"按信号标签选函数"的死分支（每类只有 1 个函数，
  该分支永不执行），并更新对应测试为"选择确定、取注册顺序第一个"。

### 测试口径修正

- `test_private_ip_blocked_unless_flagged`：原用例提交与审批都写 `allow_private=True`
  再断言 200，名不副实。现在断言"未声明内网地址 → 审批拒绝 + 出口拒绝发包"，
  另加"声明后放行"的对照用例。

### 前端构建与依赖锁定（实测，产物不入库）

在临时副本（`frontend/` 的拷贝）里重跑，确认 D6 改的三个视图仍能编译：

| 项 | 实测值 |
|---|---|
| `package-lock.json` | lockfileVersion 3，81 个条目（80 个依赖全部带 integrity），40 705 字节，**随仓库提交** |
| `npm ci` | 33 个包，`node_modules` 40 MB，3 s（本地缓存命中） |
| 版本 | vue 3.5.47 / vue-router 4.6.5 / vite 5.4.21 / @vitejs/plugin-vue 5.2.4 / rollup 4.70.2 / esbuild 0.21.5 / Node v22.23.4 |
| `vite build` | 39 模块，634 ms |
| 产物 | JS 123.16 kB（gzip 48.01 kB）、CSS 4.05 kB、index.html 0.27 kB |

`node_modules`、`dist`、`frontend/dist` 仍在 `.gitignore` 中，不入库。

**可复现性证据**：`npm install`（按范围解析）与 `npm ci`（按 lock 安装）两次构建的产物
文件名完全相同——`index-B5GWzxA0.js` / `index-BVx1Pbio.css`。Vite 的产物名带内容哈希，
文件名一致即内容一致，说明 lock 锁住的依赖树确实能重建出同一份前端。

`package.json` 里的范围写法（`^3.4.0` 等）保留不变：lock 负责"装到哪一版"，
`package.json` 负责"允许哪一段"。升级依赖时用 `npm update`，并一并提交新的 lock。

顺带修一处 lock 落了也没用的地方：`Dockerfile.frontend` 原来只 `COPY
frontend/package.json` 就 `npm install`，lock 还没进构建上下文，镜像里装的仍是按范围
解析的版本。改为 `COPY frontend/package.json frontend/package-lock.json` + `npm ci`。
（本机无 Docker，这条只做了静态修改，未跑 `docker compose build` 验证。）

## v1.1.0（2026-12-09）：扫描能力扩展

> 基准：`Web--main-v1.0.2.zip`。实测：`182 passed`；`lab-eval` 仍为
> TP=5/FP=0/FN=0/TN=10；真爬虫/8 类新漏洞/Agent 上下文均有专项测试。
> 决策理由见 `ADR-0013`。

### P0（本轮评价发现的两处）

| # | 缺陷 | 实测 | 修法 |
|---|---|---|---|
| P0-1 | 预算状态是实例单值，并发扫描互相重置 deadline/rounds | A 用满 10 轮后 B 开局，A 的第 11 轮被放行 | 按 scan_id 分桶；请求数仍按目标、并发槽仍全局，各自作用域对应计划书 |
| P0-2 | 攻击未复现直接标 REJECTED | "没打中"被当成"漏洞不存在"，过度断言 | 改 INCONCLUSIVE（不签署）；只有人工否决才 REJECTED |

### 能力增强

- **站点发现**：新增 `webvuln/discovery/`（ScopeCrawler + NullDiscoverer），
  解析链接查询串与表单字段，同域 + scope + 深度/页数上限，全走唯一出口。
  发现结果写进证据链，编排层把端点交给检测引擎。
- **载荷深化**：SQLi 增加联合/堆叠/时间型；XSS 增加事件属性/HTML 实体/
  javascript: 变体；LFI 增加 URL 编码/双重编码/冗余点；配置泄露增加 7 条路径。
  所有载荷在 `contracts/verdict.py` 单点定义。
- **新增 8 类漏洞**：SSRF、命令注入、XXE、CORS、JWT、开放重定向、SSTI、
  反序列化，各配 detector + attack function，走白名单与人工审批分级。
- **Agent 强化**：规则 Agent 按证据信号标签选载荷变体（新增 `agent/select.py`）；
  LLM prompt 携带原始 request/response 摘录，缓存键包含证据，降级路径透传上下文。
- **误报防线**：新增 `is_merely_reflected()`——载荷原文被回显不算证据，
  堵住新类型在 XSS 洞上的 5 个误报（与 v1.0.1 config_probe 同类问题）。

## v1.0.2（2026-12-08）：结论正确性与真值可信度

> 基准：`Web--main-v1.0.1.zip`。
> 实测：`164 passed`、`lab-eval` 得到 TP=5/FP=0/FN=0/TN=10、`rollback drill` 通过。
> 审计过程见 `docs/AUDIT-round2-2026-12-08.md`，决策理由见 `ADR-0012`。

这一版同样不加功能。v1.0.1 修的是"系统行为异常"的缺陷；这一版修的是
**"系统照常运行、指标照常漂亮，但结论是错的"**那一类——只能靠读代码和构造反例发现。

### 致命（会产出错误结论）

| # | 缺陷 | 实测 | 修法 |
|---|---|---|---|
| E-01 | `config_probe` 的判据含 `"="` | 任何返回 200 的 HTML 页面都判 `matched=True`（每页都有 `class="x"`），进而被标记为 `CONFIRMED` / `REPRODUCED` | 按路径选"只在该文件里才会出现"的特征短语；通用语法字符不作证据 |
| E-02 | 判定口径三处不一致 | 检测器 20%+复验、SQLi 攻击函数 20% 无复验、IDOR 15%。同一页面可同时得到"不是注入"与"已复现" | 载荷与判定统一到 `contracts/verdict.py`，四处调用同一函数 |

### 严重（真值可信度 / 证据强度）

| # | 缺陷 | 实测 | 修法 |
|---|---|---|---|
| E-03 | 靶场按检测器载荷字面量分支（`if "1'='1" in q`） | `TP=5/FP=0` 是同源自证；语义等价载荷 `' AND 1=1 -- ` 落不到同一分支 | 靶场改为真 SQLite 查询 / 真模板渲染 / 真 `normpath` 路径拼接 |
| E-04 | 载荷缺尾部注释符 | `' AND '1'='1` 拼进 `LIKE '%{input}%'` 后变成 `'1'='1%'`，恒假；恒真恒假都返回 0 行 | 改为 `' AND '1'='1' -- `，注释掉模板残留 |
| E-05 | 锚点与链同库 | 能改链的人通常也能改 `evidence_anchor` 表，两边一致即通过 | 锚点迁到证据目录之外的独立文件 + Ed25519 签名 |
| E-06 | 删锚点文件即退回"首次运行" | 截断检测一句话绕过 | 只有空链允许无锚点；其余判失败，需显式 `rebuild()` |
| E-07 | 回滚快照不含锚点 | "备份 → 继续写入 → 恢复"后 `verify()` 误报证据被篡改 | 快照/恢复包含 `evidence.anchor.json` |

### 真值集与测试

| 项 | v1.0.1 | v1.0.2 |
|---|---|---|
| 真值集条目 | 13（5 正 + 8 负） | **15（5 正 + 10 负）** |
| TP / FP / FN / TN | 5 / 0 / 0 / 8 | **5 / 0 / 0 / 10** |
| 测试 | 106 / 23 文件 | **164 / 27 文件** |

新增两条 config 负样本（`.env`、`server-status` 均返回 404），使每种漏洞类型都有
正负样本对照（`test_truth_set_covers_both_positive_and_negative_for_each_type` 守卫生效）。

### 为什么精确率仍是 100%

顺序是**先让误报暴露，再修掉误报**：靶场语义化后，`config_probe` 的 `"="` 判据
在正常页面上立刻命中；旧关键字表在同一靶场上报出 4 个误报。先加严测试、再看指标。

同时如实降级结论：`100%` 仍**不可外推到真实系统**——靶场与检测器同一作者，负样本
10 条中有 7 条是同一页面的惰性参数（`lang`/`doc`），另外 3 条是 404 路径。这一条写在 `eval/truth-set.md` 与 `COMPLETION.md` §7。

---

## v1.0.1（2026-12-08）：缺陷修复

> 基准：`Web--main-v1.0.0.zip`。
> 实测：`106 passed`、`lab-eval` 得到 TP=5/FP=0/FN=0/TN=8、`rollback drill` 通过。
> 完整审计过程与复现方法见 `docs/AUDIT-2026-12-08.md`，决策理由见 `ADR-0011`。

这一版不加功能，只修 v1.0.0 复核出的缺陷。**它们不属于"环境缺失导致未验证"那一类**
（无 Docker / 无 node / 无 API key），而是本机就能复现的功能性错误。

### 致命（会丢数据 / 破坏核心承诺）

| # | 缺陷 | 实测 | 修法 |
|---|---|---|---|
| D-01 | 共享 `sqlite3.Connection` 无互斥 | 8 线程 480 条只落库 **84** 条，7 个异常 | `RLock` 包住所有语句 + WAL + `busy_timeout` |
| D-02 | `append()` 的 `prev_hash` 读改写非原子 | 6 线程 120 条只写入 **29** 条，`verify()`=**False** | `append()` 整体持锁，记录数增量维护 |
| D-03 | `jwt_secret` 默认值被静默接受 | 用 `change-me-in-production` 可签出 `role=admin` 令牌并被接受 | `Settings.validate_security()` 在 Web 入口拒绝启动 |

### 严重（可绕过的安全判定）

| # | 缺陷 | 实测 | 修法 |
|---|---|---|---|
| D-04 | 授权范围用字符串前缀比较 | `/api/../admin`、`/api/..%2fadmin` 等 **5/5 全部放行** | `normalize_scope_path()`：解码到不动点 + 按段拒绝 `..` |
| D-05 | SSRF 的 TOCTOU | 校验一次 IP、发包再解析一次；DNS 可在两次之间换答案 | `Transport.send_pinned()` 用 `pinned_dns` 钉住已校验 IP |
| D-05b | 环境代理绕过 SSRF 校验 | 钉到 `127.0.0.1` 的请求仍被 `http_proxy` 转发到远端 | `RequestsTransport` 默认 `trust_env=False` |
| D-06 | SQLi 检测器误报 | 页面写 "Powered by MySQL" 必误报；动态长度页面 **5/30** 次误报 | 删裸产品名关键字；布尔候选要求重放响应逐字节相同 |
| D-07 | 哈希链不防尾部截断 | 10 条删到 6 条，`verify()` 仍 **True** | 新增 `evidence_anchor` 表（migration v2），`verify()` 比对 |

### 工程

| # | 缺陷 | 修法 |
|---|---|---|
| D-08 | 导入 `webvuln.web.app` 即建库建目录 | 改为 PEP 562 `__getattr__` 懒加载 |
| D-09 | 基线请求在参数循环内重发 | 移到循环外，5 参数从 20 请求降到 7 |

### 真值集与测试

| 项 | v1.0.0 | v1.0.1 |
|---|---|---|
| 真值集条目 | 10（5 正 + 5 负） | **13（5 正 + 8 负）** |
| TP / FP / FN / TN | 5 / 0 / 0 / 5 | **5 / 0 / 0 / 8** |
| 测试 | 73 / 16 文件 | **106 / 23 文件** |

新增非定制负样本（`docs/AUDIT-2026-12-08.md` M-01）：默认页带真实站点常见的
`Powered by MySQL 8.0 · SQLite 3.42` 页脚与数据库说明侧栏，新增 `doc` 惰性参数。
**有效性已验证**：用旧关键字表跑同一靶场，检测器报出 `q, page, id, lang, doc`，
其中 4 个是误报；换新表后只剩 `q`。

同时删除了一条虚的负样本（`idor` + `lang`——`IDORDetector.alt()` 根本不处理
`"zh"` 这类值，这条 TN 从未被真正检验），改为 `doc="1"`（数字值，会被真的探到）。

测试里写死的 `(5,0,0,5)`、`user_version == 1`、`len(entries) == 10` 全部改为读常量——
真值集一扩容就误报，这正是"改测试让它变绿"的入口。

### 兼容性

- CLI 命令、HTTP API 路径、`Container` 属性名**全部不变**；
- `Transport.send()` 仍是抽象方法，老实现与测试替身无需改动
  （`send_pinned()` 是带默认实现的钩子）；
- 数据库迁移自动升到 v2，旧库直接可用，不丢数据；
- **唯一的行为变化**：未配置 `WEBVULN_JWT_SECRET` 时 Web 服务不再启动。

---

## v1.0.0（2026-12-08）：完成态

> 基准：`Web--main-v0.3.0-intermediate.zip`（中间版）。
> 实测：`73 passed`、`lab-eval` 得到 TP=5/FP=0/FN=0/TN=5、`rollback drill` 通过。
> 证据见 `eval/evidence-2026-12-08.md`。

### 一、先修掉的 3 个"包起来但跑不通"的缺陷

中间版从未在本机跑过测试，解压后 `pytest` 直接崩：

| # | 缺陷 | 表现 | 修法 |
|---|---|---|---|
| 1 | `truth_entries.exists` 用了 SQL 关键字做列名 | `Database()` 建表即 `OperationalError`，全项目起不来 | 列名改为 `is_vulnerable`（`db/database.py`、`db/migrations.py`） |
| 2 | 中危"批准后执行"把 `candidates` 行 dict 传给攻击函数 | 一点"批准执行"就 `AttributeError`，中危永远无法验证 | `_as_candidate()` 统一转成 `FindingCandidate` |
| 3 | `attacks/__init__.py` 漏登记 IDOR / 配置暴露攻击函数 | 检测器报了也只会 `candidate_suspended`，表现为漏报 | 补齐 5 个 `import` |

另有 2 处"逻辑对但口径错"的修正：评测结果入库后未把 `metrics` 提层（报告 FN 永远 null）、
`agent_mode=llm` 缺 provider 时静默退回规则 Agent（改为显式报错）。

### 二、新增能力

| 能力 | 落点 | 验证 |
|---|---|---|
| 真值集评测（TP/FP/FN/TN + 精确率/召回率） | `application/evaluation_service.py`、`infrastructure/repositories.py`（TruthRepository / EvaluationRunRepository） | `tests/test_evaluation.py`（7） |
| 内置离线靶场（源码级真值，不依赖 Docker） | `webvuln/lab/{target,truth,runner}.py` | `tests/test_lab_end_to_end.py`（3） |
| CLI：`register-target` / `approve-target` / `truth-load` / `truth-eval` / `lab-eval` / `lab-serve` | `webvuln/cli.py` | 手工实测（见 eval 证据） |
| 前端统计页（零依赖内联 SVG：类型分布 + 状态环形图 + KPI） | `frontend/src/views/Stats.vue`、`main.js`、`App.vue` | 未编译（见 COMPLETION §7） |
| 证据页展示 manifest（加密/签名/验签结果） | `frontend/src/views/Evidence.vue` | 同上 |
| 回滚演练自动化（快照→篡改→恢复→校验） | `scripts/rollback.py` | `rollback.py drill` 实测通过 |
| 演示密钥生成 | `webvuln/evidence/keygen.py` | `tests/test_evidence_protection.py`、`test_conclusion_signing.py` |

### 三、分层重构（高内聚低耦合）

| 变化 | 之前 | 现在 |
|---|---|---|
| 装配 | `container.py:38` 一行 300+ 字符的"上帝装配行" | `bootstrap.build_components()` 分步装配，`Container` 只做属性门面 |
| 编排 | `pipeline.py` 同时做编排 + 写 SQL + 状态机 | `application/scan_service.py` 只编排；SQL 全部下沉到 `infrastructure/repositories.py` |
| 依赖方向 | `pipeline` import `DetectorEngine`/`AttackExecutor` 具体类 | 只依赖 `contracts.detector.DetectorEngineContract`、`contracts.attack.AttackExecutorContract` |
| 待签载荷 | 应用层 import `evidence/signer.py` | 上移到 `contracts/signing.py`（"签什么"唯一） |
| 路由 | `approvals`/`conclusions`/`scans` 自己写 SQL | 一律走仓储，路由只做鉴权与转发 |
| 守卫 | 靠人记规范 | `tests/test_architecture.py` 用 AST 静态检查（8 条） |

兼容性：`webvuln/pipeline.py` 保留为 `ScanService` 的垫片；`Container` 的属性名
（`c.pipeline`、`c.evidence`…）不变；对外 CLI/API 路径不变；旧测试 35 条继续全绿。

### 四、版本与文档

- 版本号统一 `1.0.0`（`config.py`、`__init__.py`、`evidence/store.py`、`frontend/package.json`）
- 新增 ADR-0009（分层与组合根）、ADR-0010（离线靶场作真值来源）
- 更新 `README.md`、`docs/COMPLETION.md`、`plan.md`、`global.md`、`tasks/`、`eval/truth-set.md`、
  `release/rollback.md`、`design/spec/{contracts,data-model}.md`、`docs/conventions/code-style.md`
- `中间版本说明.txt` 保留为历史记录（其"未完成"结论已被本版本取代）

---

## v0.2.0（历史）：批次 1 代码 + 批次 2 文档

> 版本：0.2.0　基准：`Web--main`（你桌面那份的全量文件）

>
> **批次 1（代码/测试/脚本）已在你机器上实测通过**：
> `pytest -q → 35 passed, 1 warning in 11.96s`；`sim-demo → candidates=2 / auto_executed=2 / finished`。
>
> **批次 2（六项交付文档）** 在本文第七节，全部数字取自上述实测结果（不再有"文档超前于代码"）。

## 一、怎么用（**合并覆盖，不要删除原目录**）

> ⚠️ 本目录只含"改动过的文件"，**不含**未改动的 `__init__.py`、`db/`、`detector/` 等。
> 所以只能"覆盖同名文件"，**不能**先删掉原项目的 `webvuln/` 再拷过去。

## 一、怎么用（**合并覆盖，不要删除原目录**）

> ⚠️ 本目录只含"改动过的文件"，**不含**未改动的 `__init__.py`、`db/`、`detector/` 等。
> 所以只能"覆盖同名文件"，**不能**先删掉原项目的 `webvuln/` 再拷过去。
>
> ⚠️ 四个脚本（`.cmd` / `.ps1`）**刻意只用英文字符**：`cmd.exe` 按系统代码页
> （中日文环境是 932/936）读取批处理，`.ps1` 在 PowerShell 5.1 下无 BOM 也按 ANSI 读，
> 写中文会导致整行被拆坏。要改脚本请保持 ASCII。

**第 1 步：合并覆盖到项目（自动备份 `.bak-v01`）**

```powershell
cd D:\OneDrive\ドキュメント\deepseek-harness\default-workspace\web--main-upgrade

.\scripts\apply-upgrade.cmd "C:\Users\Lenovo\Desktop\Web--main" dry   # 预演，只看清单
.\scripts\apply-upgrade.cmd "C:\Users\Lenovo\Desktop\Web--main"       # 真写
```

> 不想用脚本也可以纯手抄（最不容易出岔子）：
> ```cmd
> cd /d D:\OneDrive\ドキュメント\deepseek-harness\default-workspace\web--main-upgrade
> xcopy webvuln   C:\Users\Lenovo\Desktop\Web--main\webvuln   /E /Y /I
> xcopy tests     C:\Users\Lenovo\Desktop\Web--main\tests     /E /Y /I
> xcopy frontend  C:\Users\Lenovo\Desktop\Web--main\frontend  /E /Y /I
> xcopy scripts   C:\Users\Lenovo\Desktop\Web--main\scripts   /E /Y /I
> copy  requirements.txt C:\Users\Lenovo\Desktop\Web--main\
> ```

**第 2 步：验证**（在项目根目录）

```powershell
cd C:\Users\Lenovo\Desktop\Web--main
python -m pip install -r requirements.txt
.\scripts\verify.cmd
```

**第 3 步**：把 `verify.cmd` 的完整输出贴给我，我据此写批次 2 的文档（只写"已验证"的事）。

**手动方式**：把本目录下的 `webvuln/`、`tests/`、`frontend/`、`scripts/`、`requirements.txt`
逐个覆盖到 `C:\Users\Lenovo\Desktop\Web--main\` 对应位置（同名替换，其余保留）。

> 若已有 `data/app.db` 与 `evidence/chain.jsonl`：建议先备份再删掉重建（见下文"兼容性"）。
> 只是快速验证的话，直接删即可。

## 二、新增文件

| 文件 | 作用 |
|---|---|
| `webvuln/contracts/budget.py` | 预算契约：`BudgetExceeded` 异常 + `BudgetGuardContract` 抽象（四项口径唯一来源） |
| `webvuln/budget.py` | `BudgetGuard` 实现：时长/轮次/请求数/并发四闸；`NullBudget` 供离线模拟使用 |
| `webvuln/agent/llm_agent.py` | 可插拔 LLM Agent（M3b 骨架）+ `ScriptedLLM`（脚本化、**不触网**） |
| `tests/test_llm_agent.py` | LLM Agent 白名单校验 / 决策来源 / 降级路径测试（不触网） |
| `scripts/verify.ps1` | 一键校验：语法编译 + pytest + 离线演示 |
| `requirements.txt` | 移到仓库根（原 `docs/requirements.txt` 是 Dockerfile 找不到的那个） |

## 三、修改文件

| 文件 | 改了什么 | 对应计划书条目 |
|---|---|---|
| `webvuln/config.py` | 新增 `app_version`、`agent_mode`；四项预算与版本全部支持环境变量覆盖 | 5.2、9 章 |
| `webvuln/models/schemas.py` | `HttpSpec.context`（probe/attack）、`EvidenceRecord.app_version` | 5.2、4.1 |
| `webvuln/authz/egress.py` | 新增 `send_attack()`：标记 `context=attack`、按目标计数、**发包前**拦截 | 9 章请求数上限 |
| `webvuln/authz/service.py` | 新增 `assert_approval_allowed()`：中危→approver、高危→signer 的唯一判定处 | 4.1 |
| `webvuln/attacker/executor.py` | 并发信号量（经 BudgetGuard）+ 攻击流量走 `send_attack` | 9 章并发上限 |
| `webvuln/attacker/attacks/*.py` | 三个攻击函数改调 `gateway.send_attack()` | 4.2 |
| `webvuln/evidence/store.py` | 写入 `app_version`；`manifest()` 扩成逐条索引（含 conclusion_ids / signature 预留位）；`verify_scan` 去掉 O(n²) | 5.2、10 章 |
| `webvuln/pipeline.py` | 时长/轮次强制；`stopped_budget`/`budget_exceeded`；`AgentDecisionError` 改为候选挂起；异常→`failed`；审批角色下沉 | 2.3、5.3、9 章 |
| `webvuln/container.py` | 接线 `BudgetGuard`、`app_version`、可选 LLM Provider | 3.1 |
| `webvuln/contracts/{authz,evidence,report}.py` | 补契约：`assert_approval_allowed`、`manifest`、`summary`/`metrics_global` | 3.1 契约唯一 |
| `webvuln/report/reporter.py` | 新增 `metrics_global()`：`/api/stats` 与报告层口径合一 | 2.3 可复现 |
| `webvuln/web/routers/{approvals,reports}.py` | 审批把角色传给服务层；stats 改调 reporter | 4.1、2.3 |
| `webvuln/web/app.py` | 版本号 0.2.0；health 带 `app_version` | 5.2 |
| `webvuln/sim/runner.py` | 证据存储带 `app_version` | 5.2 |
| `tests/test_budget.py` | **只修测试自身的 bug**：建账号密码 `a1`/`s1` 不足 6 位（`UserService` 要求 ≥6），断言一字未改 | — |
| `frontend/src/{api.js,views/*.vue}` | 401 跳转、审批按钮按角色显示、审批理由非空校验、版本号 0.2.0 | F7 |
| `webvuln/__init__.py` | `__version__ = "0.2.0"` | — |

## 四、明确**没有**改的（避免误解）

- **没有**改任何测试断言来凑通过；改的只有 `test_budget.py` 里那两个短密码。
- **没有**改数据库表结构（`db/database.py` 原样），老库可直接用。
- **没有**真接 LLM API（按你的选择，只做可插拔骨架 + 不触网的 `ScriptedLLM`）。
- **没有**加第三方依赖（预算/并发/JWT 全用标准库）。
- **没有**动 `webvuln/db/`、`webvuln/detector/`、`webvuln/contracts/{agent,attack,detector,transport}.py`。

## 五、兼容性说明（会咬人的两点）

1. **证据链**：`EvidenceRecord` 新增 `app_version`。为了让**旧链仍然校验通过**，
   哈希计算时对空的 `app_version` 字段做了排除（`_body()`），所以老 `chain.jsonl`
   不会因为升级而"假篡改"。但如果你是拿新库跑新链，无需关心。
2. **扫描状态**：新增 `stopped_budget` / `failed` 两个值。旧数据里只有
   `running` / `finished`，不影响读取。若有前端/脚本按状态做全等判断，需要补这两个分支。

## 六、本批的验收口径（已实测）

| 期望 | 实测 |
|---|---|
| 9 个原有测试文件 + 1 个新增，全绿 | **35 passed, 1 warning in 11.96s** |
| 预算四项都真被执行 | `test_budget.py` 4 条全过 |
| 运行身份与 manifest 逐条索引 | `test_evidence_manifest.py` 4 条全过 |
| 离线演示仍能跑通 | candidates=2 / auto_executed=2 / status=finished |
| 证据链可独立校验 | `sim_out/evidence/chain.jsonl` 生成成功 |

唯一告警：`starlette.testclient` 对 httpx 的弃用提示（第三方，非本项目代码）。

## 七、批次 2：六项交付文档

| 勾选项 | 文件 |
|---|---|
| ① 需求 | `brief/requirements.md` |
| ② 规约 | `design/spec/contracts.md`、`design/spec/data-model.md`、`design/spec/behavior.md` |
| ③ ADR（含前置调研） | `design/adr/ADR-0001…0008`（8 篇，每篇都有"前置调研"） |
| ④ 项目级 Harness | `AGENTS.md`、`CONTRIBUTING.md`、`docs/conventions/{code-style,logging,observability}.md` |
| ⑤ Global / Plan / Tasks | `global.md`、`plan.md`、`tasks/README.md` + `tasks/T-01…T-10` |
| ⑥ 代码 + 评测证据 | 代码见批次 1；`eval/evidence-2026-11-11.md`、`eval/truth-set.md` |
| 索引 | `README.md`（仓库根，重写）、`docs/README.md`（改为迁移说明）、`docs/COMPLETION.md`（六项对照） |
| 交付配套 | `release/rollback.md`、`review/README.md` |

> 文档中所有"已验证"均指向 `eval/evidence-2026-11-11.md` 的原始输出；
> 未完成项统一列在 `docs/COMPLETION.md` 第 7 节。
