# 接口契约规约（design/spec/contracts.md）

> 一句话：**模块之间只能通过 `webvuln/contracts/` 的抽象与 `models/schemas.py` 的模型通信**，
> 具体实现互不可见；唯一的"知道所有实现"的地方是 `bootstrap.py`（组合根），
> `container.py` 只是把装配结果挂成属性的门面。

## 1. 契约清单

| 契约文件 | 抽象 | 实现 | 依赖方 | 变更影响面 |
|---|---|---|---|---|
| `contracts/agent.py` | `DecisionAgent.decide()` | `RuleAgent`、`LLMAgent`、`ResilientLLMAgent` | ScanService | 换决策策略 |
| `contracts/attack.py` | `AttackFunction.execute()`、`AttackRegistry`、`AttackExecutorContract`、`@register_attack` | 5 个 probe + 注册表 + `AttackExecutor` | ScanService、Agent | 新增漏洞验证能力 |
| `contracts/transport.py` | `Transport.send()` | `RequestsTransport`、`MockTransport`、测试 Fake | EgressGateway | 换网络栈 |
| `contracts/authz.py` | `Authorizer`（注册/审批/`assert_approval_allowed`）、`AuthorizationError`、`ApprovalForbidden`、`EgressDenied` | `AuthorizerService` | ScanService、Web | 授权口径 |
| `contracts/budget.py` | `BudgetGuardContract`（7 方法）、`BudgetExceeded`、四个 `KIND_*` | `BudgetGuard`、`NullBudget` | ScanService、Egress、Executor | 预算口径 |
| `contracts/detector.py` | `BaseDetector.detect()`、`DetectorEngineContract.run()` | SQLi/XSS/LFI/IDOR/配置暴露 + `DetectorEngine` | ScanService | 新增检测类型 |
| `contracts/evidence.py` | `EvidenceStore`（append/get/for_scan/verify/verify_scan/manifest） | `FileEvidenceStore` | ScanService、Web、Report | 换存储介质 |
| `contracts/report.py` | `Reporter`（render/summary/metrics_global） | `ReporterService` | Web、CLI | 换报告格式 |
| `contracts/protection.py` | `EvidenceProtector`（enabled/encrypt/decrypt） | `EnvelopeEvidenceProtector`（AES-256-GCM） | FileEvidenceStore | 换加密方案 |
| `contracts/signing.py` | `ConclusionSigner`（can_sign/can_verify/sign/verify）+ **`build_conclusion_payload`** | `Ed25519ConclusionSigner` | ScanService、FileEvidenceStore | 换签名算法 |

> 10 个契约。`build_conclusion_payload` 放在契约层是 1.0.0 的关键调整：
> 应用层与证据层必须对"签什么"有唯一答案，否则会出现"签名看着有、验签永远失败"。

## 2. 依赖方向（只允许箭头方向）

```
web/ 、cli ──▶ container ──▶ bootstrap ──▶ 具体实现（detector/agent/attacker/authz/evidence/report）
   │                             │
   └──▶ application ──▶ contracts + models + infrastructure
                             ▲
infrastructure（仓储/传输） ──┘（只实现契约，不认识业务规则）
```

硬规则（评审必查，`tests/test_architecture.py` 自动守卫）：

1. `application/` **不得** import `detector/*`、`agent/*`、`attacker/*`、`evidence/*`、`web/*`、`requests`；
   只允许 `contracts/`、`models/`、`infrastructure/`、`config`；
2. 检测器与攻击函数**不得** import `requests` / `socket`，只接收 `gateway` 参数；
3. `requests` 只允许出现在 `infrastructure/transport.py`；
4. **SQL 只允许出现在 `infrastructure/repositories.py` 与 `db/`**；`report/`、`web/routers/` 不得出现 `SELECT`；
5. 装配只允许出现在 `bootstrap.py`；`container.py` 不得 `new` 任何具体实现；
6. `db/database.py` 是唯一持有 sqlite 连接的文件，其他模块只经仓储访问。

## 3. 关键契约的方法语义

### 3.1 `DecisionAgent.decide(candidate, registry) -> AttackDecision`

- 输入：候选（含 `claim` 证据摘录）+ 注册表；
- 输出：`function_name` 必须 ∈ 该 `vuln_type` 的白名单函数，且 `reason` 必须引用候选证据；
- 失败：抛 `AgentDecisionError`（无匹配函数 / LLM 输出非法 / LLM 越界选择）。
  **编排层捕获后把候选挂起，不中断整次扫描。**

### 3.2 `AttackFunction.execute(gateway, candidate, base, decision_id) -> AttackResult`

- 只读、可逆、副作用已在 `meta.side_effects` 声明；
- 所有出站必须走 `gateway.send_attack()`（自动打 `context=attack` 并计数）；
- `matched` 的判定规则与 `meta.expected_signal` 一一对应，可机器断言。

### 3.3 `BudgetGuardContract`

| 方法 | 调用方 | 超限时 |
|---|---|---|
| `start_scan` | Pipeline | — |
| `check_time(phase)` | Pipeline（检测前 + 每候选前） | 抛 `KIND_TIME` → 扫描 `stopped_budget` |
| `check_round()` | Pipeline（每次下发决策前） | 抛 `KIND_ROUNDS` → 扫描 `stopped_budget` |
| `charge_attack_request(url)` | EgressGateway（发包前） | 抛 `KIND_REQUESTS` → 上抛给调用方 |
| `acquire_slot/release_slot` | AttackExecutor | 抛 `KIND_CONCURRENCY` → 上抛 |
| `snapshot()` | Pipeline（写证据） | — |

### 3.4 `EvidenceStore.manifest()`

返回结构固定为：

```json
{
  "app_version": "1.0.2",
  "head_hash": "<64 hex>",
  "record_count": 6,
  "verified": true,
  "anchor": {
    "path": "…/evidence.anchor.json",
    "signed": true,
    "record_count": 6,
    "reason": "锚点签名有效",
    "outside_evidence_dir": true
  },
  "protection": {
    "encryption_enabled": true,
    "encrypted_records": 6,
    "decrypt_error": "",
    "signing_enabled": true,
    "signature_verification_enabled": true
  },
  "signatures": [
    {"conclusion_id": "con-…", "signature": "<base64>", "key_id": "sign-…", "valid": true}
  ],
  "signatures_valid": true,
  "records": [
    {"id":"ev-…","kind":"scan_start","scan_id":"scan-…","hash":"…","prev_hash":"GENESIS",
     "created_at":"…","app_version":"1.0.2","encrypted":true,
     "conclusion_ids":[],"signature":null,"signature_valid":null}
  ]
}
```

`records[].signature` 只在该条证据能关联到**已签署结论**时非 `null`；`signature_valid` 是逐条验签结果，
顶层 `signatures_valid` 是"哈希链自校验通过 **且** 所有签名有效"的合取，二者不可互相替代。
`protection` 三项如实反映本次运行是否真的启用了加密/签名——未配置时 `encryption_enabled=false`、
`encrypted_records=0`，不假装已保护。

`anchor`（v1.0.2 新增）说明锚点状态。哈希链本身无法发现"尾部整段删除"——删掉最后 N 条后
剩余部分依然自洽。锚点把 `(head_hash, record_count)` 记到**证据目录之外**的独立文件并签名，
`verify()` 末尾比对，从而发现截断、替换与删除。`reason` 给出具体判据（"锚点签名有效" /
"记录数与锚点不符" / "锚点缺失"…），评审方不必猜。`signed=false` 表示当前环境没配签名私钥，
此时锚点只能防"只改链不改锚点"，防不了整体替换——这个降级是显式的，不是静默的。

**失败即失败**：`verify()` 返回 `False` 时，`reason` 会指出是第几条记录的哈希不符、还是锚点不一致。
v1.0.1 之前只有布尔值，评审方拿到 `False` 无法定位问题。

## 4. 扩展点（新增能力只碰这两处 + 一处注册）

| 想加什么 | 要改什么 | 不需要改什么 |
|---|---|---|
| 新漏洞类型 | `detector/` 加检测器 + `attacker/attacks/` 加函数 + `attacks/__init__.py` 注册 + `container.py` 一行 | pipeline / egress / evidence / report |
| 换决策策略（真实 LLM） | 实现 `DecisionLLM` 并传入 `Container(llm_provider=...)` | pipeline / 所有检测与攻击 |
| 换网络栈 | 实现 `Transport` 并替换 `container.transport` | 其余全部 |
| 换证据存储（如 DB/S3） | 实现 `EvidenceStore` 并替换容器一行 | pipeline / report |

## 5. 契约变更规则

1. 新增**抽象方法** = 破坏性变更：必须同步所有实现 + 在 `docs/COMPLETION.md` 记一条；
2. 新增**默认实现**（如 `HttpSpec.context` 有默认值）不算破坏性；
3. 任何契约变更必须附一条测试，证明旧调用方仍工作；
4. 契约文件顶部必须写明"谁依赖我、我不能依赖谁"。
