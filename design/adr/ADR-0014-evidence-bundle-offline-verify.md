# ADR-0014：证据包离线独立校验（自包含导出 + 只读校验器）

- 状态：已采纳
- 日期：2026-12-23
- 版本：v1.1.11（CR-2026-002 CR-02）
- 关联：`ADR-0004`（哈希链）、`ADR-0012`（锚点外置签名）、`design/spec/behavior.md` §10

## 1. 背景

`/api/evidence/verify` 需要登录且直读 SQLite；`python -m webvuln.cli verify-evidence`
要经组合根读库与配置；`manifest()` 也查库。评委或对方拿到导出的证据目录后，无法在
"不装平台、不碰数据库、不持签名私钥"的条件下验证证据是否完整、被截断或被替换，
不满足需求 §1 判据 3「证据链可独立校验」与跨组规则第 6 项（封存与解封核对）。

难点：证据主存是**全局单链** `chain.jsonl`（`ADR-0004`），全局锚点 `evidence.anchor.json`
绑定整条链的链头与总记录数；"属于哪次扫描"记在 SQLite 的 `evidence_index`。单次扫描
的记录在全局链里可能被其它扫描隔开（例如中危审批后 `execute_approved` 续写），所以
"按 `--scan` 过滤出的子集"既不能从 GENESIS 重放，也不能对齐全局链头。

## 2. 前置调研（备选方案对比）

| 方案 | 做法 | 优点 | 代价 / 问题 | 结论 |
|---|---|---|---|---|
| A. 全链导出 + 扫描清单 | 包内放完整 `chain.jsonl` + 扫描区间索引 | 可直接对齐全局锚点 | 包体随全库增长；"单次扫描取证"需要读者自己筛 | 未采纳（包臃肿，且扫描视图仍要额外解析） |
| B. 扫描级子链 + 导出时重签扫描级锚点 | `records.jsonl` 只放该扫描记录；导出时用同一 Ed25519 签名密钥签 `scan_id / first_hash / head_hash / record_count / records_root` | 自包含、包小、单文件即可离线验；`records_root` 同时钉住集合、顺序与链头 | 需要导出时持有签名私钥（平台本就有）；锚点可信根依赖随包公钥 | **采纳** |
| C. 每扫描独立链 + 独立锚点（写入时拆分） | `chains/<scan>.jsonl` 落盘时就按扫描分链 | 无需导出重签 | 数据迁移 + 旧链兼容 + 全局验链改造，工作量 ≥5 人日 | 未采纳（改动面过大，收益同等） |
| D. 只提供 `verify-evidence` 输出 JSON | 复用在线校验 | 零开发 | 仍需数据库与配置，不是离线 | 未采纳 |

关于"包内自带公钥"的信任边界：若校验器只拿包内公钥验签，攻击者可以换私钥重签锚点并
替换公钥。本版按 CR 口径保证"换私钥重签锚点（公钥仍是平台公钥）→ `ANCHOR_SIGNATURE_INVALID`"；
对外信任根是**随包公钥与平台公布值一致**（跨组封存时登记公钥指纹）。后续如需钉死可信
公钥，可在 `verify_bundle` 加 `--expect-key <SHA256(SPKI DER)>` 比对，本 ADR 记为待办。

## 3. 决策

### 3.1 导出：`python -m webvuln.cli evidence export --scan <id> --out <dir|zip>`

实现：`webvuln/evidence/bundle.py::export_scan_bundle` + `FileEvidenceStore.export_raw_lines`
（按链顺序返回该扫描原始 JSON 行，不解密、不改写）。`--out` 以 `.zip` 结尾打 zip，否则建目录。

| 文件 | 内容 |
|---|---|
| `records.jsonl` | 该扫描的全部证据记录（链顺序）；**保持密文**，`payload` 为空、带 `payload_ciphertext` |
| `evidence.anchor.json` | 导出时由平台 Ed25519 签名密钥签署的扫描级锚点：`scan_id`、`chain_path=scan:<id>`、`first_hash`、`head_hash`、`record_count`、`records_root`、`updated_at`、`signature`、`signature_key_id`、`signed_payload_hash` |
| `public_key.b64` | 验签公钥（base64-DER，与 `WEBVULN_SIGNING_PUBLIC_KEY` 同口径） |
| `manifest.json` | 包版本、scan_id、记录数、密文条数、first/head hash、records_root、文件列表、校验命令 |
| `evaluation-ref.json` | 该扫描最近一次真值集评测引用；无则 `available=false` |
| `SHA256SUMS` | 其余 6 个文件的 SHA-256（`<hex>  <文件名>`，`sha256sum -c` 兼容） |
| `README.txt` | 三步离线复核说明 + 错误码表 + 密文边界说明 |

锚点签名口径：对 `ANCHOR_SIGNED_FIELDS` 组成对象做规范 JSON（键排序、无多余空白、UTF-8）
后取 SHA-256，`Ed25519.sign(digest.encode())`，`urlsafe-base64` 存 `signature`。
`records_root = sha256(逐条 hash + "\n" 拼接)`。

**不入包**：签名私钥、证据主密钥、任何明文载荷。导出只读：不改链、不写库。

### 3.2 离线校验：`python -m webvuln.verify_bundle <path>` / `python webvuln/verify_bundle.py <path>`

位置：顶层 `webvuln/verify_bundle.py`，**单文件自包含**（只 import 标准库 + `cryptography`，
不 import webvuln 任何其它模块；不读 SQLite、不读环境变量/配置、不读私钥、不启 FastAPI）。
`tests/test_architecture.py` 用白名单守卫：`VERIFY_BUNDLE_ALLOWED_THIRD_PARTY =
{"cryptography"}`（CR 的落点说明写「允许依赖 contracts + evidence」，本实现更严格地零平台
内部依赖，单文件复制到干净目录即可运行）。

固定输出 JSON：

```json
{"valid": true, "head_hash": "…", "record_count": 8,
 "anchor_ok": true, "anchor_signature_ok": true, "errors": []}
```

`errors[]` 每项 `{"code", "message"}`；退出码 0 通过 / 1 失败。校验顺序：
① 文件齐全（`BUNDLE_INCOMPLETE`）→ ② `SHA256SUMS`（`FILE_HASH_MISMATCH`，不是信任根）→
③ 逐条记录按 `store` 口径重算哈希（`RECORD_HASH_MISMATCH` / `RECORD_JSON_INVALID`）→
④ 公钥解析（`PUBLIC_KEY_INVALID`）→ ⑤ 锚点验签（`ANCHOR_SIGNATURE_INVALID` / `ANCHOR_UNSIGNED`）→
⑥ 锚点与记录绑定（`ANCHOR_SCAN_MISMATCH` / `ANCHOR_COUNT_MISMATCH` / `ANCHOR_RECORDS_ROOT_MISMATCH` /
`ANCHOR_HEAD_MISMATCH` / `ANCHOR_FIRST_HASH_MISMATCH`）。

五类篡改的错误码（用例在篡改后**重算 SHA256SUMS**，证明拦截不靠文件摘要）：

| 篡改 | 首个可区分错误码 | 为什么能发现 |
|---|---|---|
| 改 payload/密文 | `RECORD_HASH_MISMATCH` | 重算哈希 ≠ 记录内 hash |
| 尾部截断 | `ANCHOR_COUNT_MISMATCH` | 记录数 ≠ 锚点 record_count（且 records_root/head 变） |
| 同长度替换 / 等长记录换序 | `ANCHOR_RECORDS_ROOT_MISMATCH` | 每条记录自洽，但哈希集合摘要 ≠ 锚点 records_root |
| 替换锚点（换成别的包的合法锚点） | `ANCHOR_SCAN_MISMATCH` | 签名有效但锚点绑定 scan_id ≠ manifest |
| 换私钥重签锚点 | `ANCHOR_SIGNATURE_INVALID` | 用随包（平台）公钥验签失败 |

### 3.3 密文边界（写进 README 与判据）

`records.jsonl` 保持密文、主密钥不入包 ⇒ 第三方能验证的只有**完整性、顺序、未截断、
未替换与锚点签名**；内容语义不可读。语义复核需回平台以主密钥解密后进行。

## 4. 后果

- 正面：证据包可脱离平台/数据库/私钥离线核对；导出只读、不影响在线链与既有锚点；
  分层守卫证明校验器在"只有导出包与 cryptography"的干净环境可跑（本机实测：全新
  venv 仅装 `cryptography`，`verify_bundle.py` 退出码 0，`valid=true`）。
- 代价：导出需要签名私钥可用；锚点为导出时重签的**扫描级**锚点，与全局 `evidence.anchor.json`
  是两个文件（README 说明两者口径）；`manifest.json`/`SHA256SUMS` 本身不签名，信任根是锚点。
- 未覆盖（如实记录）：未实现可信公钥指纹固定的 `--expect-key`（见 §2）；包内不含解密能力；
  不防"拿到私钥的人"伪造（信任边界在平台签名密钥）。

## 5. 验证方式

- `python -m pytest tests/test_evidence_bundle.py -q`（8 条：目录/zip 正常包 + 五类篡改 + CLI 全链）；
- `python -m pytest tests/test_architecture.py -q`（校验器白名单 + bundle 不触网）；
- 干净环境三步复现输出记入 `docs/COMPLETION.md` §8；`lab-eval --with-crypto` `expected_match=true`。