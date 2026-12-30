"""非破坏性迁移：`PRAGMA user_version` 记录结构版本，逐级补齐，幂等可重跑。

v1：补 signature / cache_hit / scan_seq / encrypted 列与三张新表（v0.2.0 → v0.3.0）。
v2：补 `evidence_anchor` 表（v1.0.1）。哈希链本身无法发现"尾部被整段删除"——
    删掉最后 N 条后剩余部分依然是自洽的合法链。锚点把"链头 + 记录数"另存一处，
    使截断与回滚可被 `verify()` 发现。
v3：补 `llm_config` 表（v1.1.0）。
v4：候选表补 `endpoint_params`（v1.1.1）。发现层给出的参数快照必须落库，
    否则攻击阶段只能退回"目标注册时的根地址"，子页面上的漏洞必然漏报（D1）。
    同时目标表补 `auth_headers_a/b`，供 IDOR 双身份对照（D3）。
v5：候选表补 `evidence_strength`（v1.1.3）。反序列化只能确认"端点会反序列化
    攻击者可控的字节"，不能确认可用 gadget，证据强度必须随候选落库——否则
    报告与统计只能按类型给 CRITICAL，等于用漏洞类型的上限冒充本次结论的证据。
    默认 `confirmed`，对历史数据与既有检测器语义不变。
v6（v1.1.4）：
    - `users.token_version`：令牌携带版本号，每次请求与库内值比对；改密/改角色
      时自增即吊销该用户全部旧令牌。默认 0，旧令牌（无 `ver` 字段）按 0 处理，
      升级后仍可用，直到被吊销或过期（尽量兼容旧令牌）；
    - `llm_config.api_key_ciphertext`：LLM API Key 改为 AES-GCM 信封密文落库，
      旧明文列 `api_key` 在装配期迁移后清空；
    - `login_attempts` 表：登录失败/成功审计与锁定计数（重启/多进程仍有效）。
v7（v1.1.8）：
    - `targets.catalog_batch_id`：清单导入的目标带批次号，扫描面改由清单样本
      决定（不再交给爬虫），审批按批次完成；
    - `approvals.batch_id`：批量授权的每条记录都标所属批次——批量不能退化成
      "一条总记录"，否则抽查单条审批时看不到它对哪批生效；
    - `catalog_imports` 表：批次号、样本清单、allowed_hosts、来源哈希与审批留痕。
v8（v1.1.9）：
    - `targets.lfi_markers`：清单侧声明的 LFI 成功标记（样本字段或旁路标注文件
      汇总，JSON 列表）。默认 `'[]'`，旧目标行为不变（回落通用特征表）。
v9（v1.1.10）：
    - `candidates.matched_payload`：检测阶段实际命中的载荷（如 UNION），布尔
      对照无差异时攻击函数据此做回显复核；
    - `candidates.object_ids`：IDOR 检测阶段实际观察到 200 的对象编号（JSON
      列表），探针据此选取对象，不再假设对象编号从 1 开始。
v10（v1.1.13）：
    - `scans.parent_scan_id`：续跑扫描指向被续跑的中断扫描（空串 = 普通扫描）；
    - `budget_state` 表：等待审批的预算暂停状态（墙钟时间与已暂停秒数）落库，
      进程重启后仍能恢复暂停状态并继续累计，不再随内存丢失。
v11（v1.1.14）：
    - `targets.owns_resources`：公开清单 `accounts[].owns_resources` 汇总的
      对象编号线索（JSON 列表），供 IDOR 检测器发现"他人资源"编号。
"""
import sqlite3

SCHEMA_VERSION = 11


def cols(c, t):
    return {r["name"] for r in c.execute(f"PRAGMA table_info({t})")}


def add(c, t, col, ddl):
    existing = cols(c, t)
    # 迁移夹具可能只建了部分表（例如只建 targets 测目标列）；表不存在时跳过，
    # 由 database.py 的建表语句负责新库结构。
    if not existing:
        return
    if col not in existing:
        c.execute(f"ALTER TABLE {t} ADD COLUMN {col} {ddl}")


def run_migrations(c):
    v = c.execute("PRAGMA user_version").fetchone()[0]
    if v >= SCHEMA_VERSION:
        return
    if v < 1:
        add(c, "conclusions", "signature", "TEXT NOT NULL DEFAULT ''")
        add(c, "conclusions", "signature_key_id", "TEXT NOT NULL DEFAULT ''")
        add(c, "conclusions", "signed_payload_hash", "TEXT NOT NULL DEFAULT ''")
        add(c, "decisions", "cache_hit", "INTEGER NOT NULL DEFAULT 0")
        add(c, "evidence_index", "scan_seq", "INTEGER")
        add(c, "evidence_index", "encrypted", "INTEGER NOT NULL DEFAULT 0")
        add(c, "evidence_index", "signature", "TEXT NOT NULL DEFAULT ''")
        c.executescript("""CREATE TABLE IF NOT EXISTS decision_cache(cache_key TEXT PRIMARY KEY,response_json TEXT NOT NULL,created_at TEXT NOT NULL,hits INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS truth_entries(id TEXT PRIMARY KEY,benchmark TEXT NOT NULL,vuln_type TEXT NOT NULL,endpoint TEXT NOT NULL,parameter TEXT NOT NULL DEFAULT '',is_vulnerable INTEGER NOT NULL,notes TEXT NOT NULL DEFAULT '',UNIQUE(benchmark,vuln_type,endpoint,parameter));
CREATE TABLE IF NOT EXISTS evaluation_runs(id TEXT PRIMARY KEY,scan_id TEXT NOT NULL,benchmark TEXT NOT NULL,metrics_json TEXT NOT NULL,created_at TEXT NOT NULL);""")
        counts = {}
        for r in c.execute("SELECT id,scan_id FROM evidence_index ORDER BY created_at,id"):
            counts[r["scan_id"]] = counts.get(r["scan_id"], 0) + 1
            c.execute("UPDATE evidence_index SET scan_seq=? WHERE id=?",
                      (counts[r["scan_id"]], r["id"]))
    if v < 2:
        c.executescript("""CREATE TABLE IF NOT EXISTS evidence_anchor(
  chain_path TEXT PRIMARY KEY,
  head_hash TEXT NOT NULL,
  record_count INTEGER NOT NULL,
  updated_at TEXT NOT NULL
);""")
    if v < 3:
        c.executescript("""CREATE TABLE IF NOT EXISTS llm_config(
  id INTEGER PRIMARY KEY CHECK (id=1),
  enabled INTEGER NOT NULL DEFAULT 0,
  provider TEXT NOT NULL DEFAULT 'openai',
  base_url TEXT NOT NULL DEFAULT '',
  model TEXT NOT NULL DEFAULT '',
  api_key TEXT NOT NULL DEFAULT '',
  updated_at TEXT,
  updated_by TEXT
);""")
    if v < 4:
        # 旧行取默认值：空对象表示"该候选没有记录端点参数"，攻击阶段据此
        # 退回目标注册参数（兼容 v1.1.0 及更早的候选）。
        add(c, "candidates", "endpoint_params", "TEXT NOT NULL DEFAULT '{}'")
        add(c, "targets", "auth_headers_a", "TEXT NOT NULL DEFAULT '{}'")
        add(c, "targets", "auth_headers_b", "TEXT NOT NULL DEFAULT '{}'")
    if v < 5:
        add(c, "candidates", "evidence_strength", "TEXT NOT NULL DEFAULT 'confirmed'")
    if v < 6:
        add(c, "users", "token_version", "INTEGER NOT NULL DEFAULT 0")
        add(c, "llm_config", "api_key_ciphertext", "TEXT NOT NULL DEFAULT ''")
        c.executescript("""CREATE TABLE IF NOT EXISTS login_attempts(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL,
  ip TEXT NOT NULL,
  success INTEGER NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_login_attempts_user_time
  ON login_attempts(username, created_at);""")
    if v < 7:
        add(c, "targets", "catalog_batch_id", "TEXT NOT NULL DEFAULT ''")
        add(c, "approvals", "batch_id", "TEXT NOT NULL DEFAULT ''")
        c.executescript("""CREATE TABLE IF NOT EXISTS catalog_imports(
  id TEXT PRIMARY KEY,
  target_id TEXT NOT NULL,
  mode TEXT NOT NULL,
  testbed_version TEXT NOT NULL,
  rules_version TEXT NOT NULL,
  sample_count INTEGER NOT NULL,
  samples TEXT NOT NULL,
  accounts TEXT NOT NULL,
  allowed_hosts TEXT NOT NULL DEFAULT '[]',
  registered_probes TEXT NOT NULL DEFAULT '[]',
  source_sha256 TEXT NOT NULL DEFAULT '',
  source_name TEXT NOT NULL DEFAULT '',
  written_authz_scope TEXT NOT NULL DEFAULT '',
  imported_by TEXT NOT NULL,
  imported_at TEXT NOT NULL,
  approved_by TEXT,
  approved_at TEXT,
  approve_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_catalog_imports_target
  ON catalog_imports(target_id);""")
    if v < 8:
        add(c, "targets", "lfi_markers", "TEXT NOT NULL DEFAULT '[]'")
    if v < 9:
        add(c, "candidates", "matched_payload", "TEXT NOT NULL DEFAULT ''")
        add(c, "candidates", "object_ids", "TEXT NOT NULL DEFAULT '[]'")
    if v < 10:
        add(c, "scans", "parent_scan_id", "TEXT NOT NULL DEFAULT ''")
        c.executescript("""CREATE INDEX IF NOT EXISTS idx_scans_parent
  ON scans(parent_scan_id);
CREATE TABLE IF NOT EXISTS budget_state(
  scan_id TEXT PRIMARY KEY,
  target_url TEXT NOT NULL DEFAULT '',
  started_wall REAL NOT NULL,
  rounds INTEGER NOT NULL DEFAULT 0,
  requests INTEGER NOT NULL DEFAULT 0,
  paused_at_wall REAL,
  paused_seconds REAL NOT NULL DEFAULT 0,
  approval_wait_seconds REAL NOT NULL DEFAULT 0
);""")
    if v < 11:
        add(c, "targets", "owns_resources", "TEXT NOT NULL DEFAULT '[]'")
    c.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
