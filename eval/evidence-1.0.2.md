# v1.0.2 复验证据

> 采集时间：2026-12-08　环境：Windows 11 + Python 3.13.12
> 采集方式：在 `D:\_verify3` 全新解压目录执行，非开发目录
> 关联：`docs/AUDIT-round2-2026-12-08.md`（缺陷复现方法）、`ADR-0012`（决策理由）

## 1. 全量测试

```
$ python -m pytest -q
164 passed, 2 warnings in 36.77s
```

27 个测试文件。相比 v1.0.1 的 106 条增加 58 条，全部是这一轮缺陷的回归：

| 文件 | 条数 | 钉住什么 |
|---|---|---|
| `test_verdict.py` | 14 | 判定三种结局；检测器与攻击函数结论必须一致 |
| `test_config_probe.py` | 12 | `"="` 不再算证据；正常 HTML 页永不判暴露 |
| `test_anchor_external.py` | 12 | 锚点在目录外；四种篡改/伪造/删除攻击全部失败 |
| `test_lab_semantic.py` | 20 | 等价载荷命中；`foo/../bar` 不判穿越；源码无字面量分支 |

两条告警均为第三方弃用提示（opentelemetry、starlette testclient），非本项目代码问题。

## 2. 离线靶场评测（加密 + 签名）

```
$ python -m webvuln.cli lab-eval --out ./lab_out --with-crypto

TP=5  FP=0  FN=0  TN=10   PRECISION=1.0  RECALL=1.0   truth_total=15
expected_match = True
evidence_verified = True
signatures_valid = True
records = 32        encrypted = 32/32
candidates = 5      pending_approval = 1
```

`manifest.json` 的锚点字段：

```json
{
  "path": "...\\lab_out\\evidence.anchor.json",
  "signed": true,
  "record_count": 32,
  "reason": "锚点签名有效",
  "outside_evidence_dir": true
}
```

真值集从 13 条扩到 15 条（新增 `.env`、`server-status` 两条 404 负样本），
TN 从 8 变为 10。每种漏洞类型现在都有正样本与负样本对照，由
`test_truth_set_covers_both_positive_and_negative_for_each_type` 守卫。

## 3. 回滚演练

```
$ python scripts/rollback.py drill
[1/5] 生成一份真实数据（离线靶场评测）...  完成
[2/5] 打快照 ...                          head=c1199b39441209d1… records=32
[3/5] 校验快照本身 ...                    verified=True 记录 32 条
[4/5] 模拟事故：篡改证据链一行 ...          verified=False（期望 False）
[5/5] 从快照恢复并校验 ...                verified=True，与快照一致
演练通过：快照可恢复、篡改可发现、恢复后可校验。
```

快照现在包含 `evidence.anchor.json`。不加这一步时，"备份 → 系统继续写入 →
恢复旧快照"会让恢复出的链与仍指向新链的锚点不符，`verify()` 误报"证据被篡改"
（实测：修复前恢复后 False，修复后 True 且条数正确回退）。

## 4. 缺陷定点复验

### 4.1 结论层误判（E-01）

| 场景 | v1.0.1 | v1.0.2 |
|---|---|---|
| 正常 HTML 首页（`<div class="hero">`） | `matched=True` | **False** |
| 404 的 `.git/HEAD` | False | False |
| 真 `.git/HEAD`（`ref: refs/`） | True | True |
| `.env` 但返回正常 HTML | True | **False** |
| `.env` 真泄露（`DB_PASSWORD=`） | True | True |

### 4.2 判定口径（E-02）

```
$ python -m pytest tests/test_verdict.py -q
14 passed
```

其中两条直接断言一致性：

- `test_detector_and_attack_function_agree_on_vulnerable_target`：检测器报注入时，
  攻击函数必须也判 `matched=True`
- `test_detector_and_attack_function_agree_on_dynamic_page`：动态页面上检测器不产
  候选，攻击函数即使被强行调用也必须判 `matched=False`

### 4.3 靶场语义化（E-03 / E-04）

```
q=book' AND '1'='1' --    → 200, 4 行, 1169 字节
q=book' AND '1'='2' --    → 200, 0 行,  740 字节     差异 37%
q=book' AND 1=1 --        → 200, 4 行, 1165 字节     语义等价，结果一致
q=book' AND 'a'='a' --    → 200, 4 行               语义等价，结果一致
q=book'                   → 500, "OperationalError: unrecognized token: \"'\""
page=../../../../etc/passwd → 200, 命中 root:x:0:0:
page=foo/../bar           → 200, 不命中（归一化后仍在根内）
page=....//....//etc/passwd → 200, 不命中（同上）
id=1 / id=2               → 1283 / 1821 字节，差异 30%
```

`test_lab_source_has_no_literal_payload_matching` 用正则剥掉文档字符串后断言
`lab/target.py` 源码里不含 `1'='1`、`1'='2`、`wvxss7k`。

### 4.4 锚点外置与签名（E-05 / E-06）

| 攻击 | v1.0.1 | v1.0.2 |
|---|---|---|
| 改锚点 `record_count` 伪造条数 | 通过 | 失败：签名无效 |
| 同时改链与锚点，沿用旧签名 | 通过 | 失败：签名无效 |
| 用另一套密钥重签（`key_id` 相同） | — | 失败：公钥不匹配 |
| 删掉锚点文件 | **通过**（退回"首次运行"） | 失败：锚点缺失 |
| 空链、无锚点（真的首次运行） | 通过 | 通过 |

## 5. 仍然不能声称的事

- **真实站点的 FP 率**：靶场与检测器同一作者。语义化消除了"按载荷字面量匹配"
  这一层同源，但"靶场漏洞形态恰好是检测器擅长的那几类"的偏差仍在。负样本 10 条
  中 7 条是同一页面上的惰性参数。要得到统计意义必须在 DVWA 或真实目标上复评。
- **动态页面上的布尔盲注**：判定要求重放逐字节相同，带时间戳/CSRF token 的页面
  一律不判命中。这是为消灭误报而明确接受的漏报，不是"没测"。
- **锚点的终极形态**：当前锚点外置并签名，伪造需私钥；同时拿到证据目录写权限
  **与**签名私钥的攻击者仍可重写全部历史。彻底方案是外部时间戳服务，与"离线
  可复现"的项目约束冲突。
- **前端构建 / Docker / 真实 LLM**：与 v1.0.0 起的状态相同，仍未验证（见
  `COMPLETION.md` §7）。
