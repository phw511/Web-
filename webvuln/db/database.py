"""SQLite 持久化。仅本模块持有连接，其他模块通过 Database 执行 SQL。

选 sqlite3 标准库而非 ORM：减少依赖、满足"干净环境无手工修补"验收；
表结构即契约，schema 内联于本文件便于评审。

并发模型（v1.0.1 修正）：
- 单个 `sqlite3.Connection` 被所有线程共享，**必须在锁内使用**；
  sqlite3 的 `check_same_thread=False` 只是"允许"跨线程，不做任何互斥，
  无锁并发会出现 `InterfaceError: bad parameter or other API misuse`
  与静默丢写（v1.0.0 实测 8 线程 480 条只落库 84 条）。
- 用 `threading.RLock`：仓储层存在"读一次再写一次"的组合调用，
  可重入锁避免同一线程内嵌套加锁自锁。
- 开 WAL + busy_timeout：让读不阻塞写、写冲突时等待而不是立刻抛
  `database is locked`。这两项是跨进程/跨连接场景的兜底，锁只解决进程内。
"""
from __future__ import annotations

import sqlite3
import threading
from pathlib import Path
from webvuln.db.migrations import run_migrations

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  username TEXT PRIMARY KEY,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL,
  created_at TEXT NOT NULL,
  token_version INTEGER NOT NULL DEFAULT 0   -- v1.1.4：自增即吊销该用户全部旧令牌
);
CREATE TABLE IF NOT EXISTS targets(
  id TEXT PRIMARY KEY,
  url TEXT NOT NULL UNIQUE,
  scope TEXT NOT NULL,               -- JSON: list[str]
  base_params TEXT NOT NULL DEFAULT '{}',  -- JSON: dict[str,str]
  justification TEXT DEFAULT '',
  status TEXT NOT NULL,              -- pending/approved/rejected
  submitted_by TEXT NOT NULL,
  submitted_at TEXT NOT NULL,
  approved_by TEXT,
  approved_at TEXT,
  expires_at TEXT,
  allow_private INTEGER DEFAULT 0,
  catalog_batch_id TEXT NOT NULL DEFAULT '',  -- v1.1.8：清单导入批次（手工注册为空）
  lfi_markers TEXT NOT NULL DEFAULT '[]',     -- v1.1.9：清单声明的 LFI 成功标记（JSON 列表）
  owns_resources TEXT NOT NULL DEFAULT '[]'   -- v1.1.14：清单账号声明的资源编号线索（JSON 列表）
);
CREATE TABLE IF NOT EXISTS scans(
  id TEXT PRIMARY KEY,
  target_id TEXT NOT NULL,
  status TEXT NOT NULL,
  started_by TEXT NOT NULL,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  parent_scan_id TEXT NOT NULL DEFAULT ''  -- v1.1.13：续跑扫描指向被续跑的中断扫描
);
-- 索引 idx_scans_parent 不写在这里：旧库的 scans 尚无 parent_scan_id 列，
-- executescript 先于迁移执行会报 no such column；由迁移 v10 统一建立。
-- v1.1.13：等待人工审批期间的预算暂停状态落库（墙钟时间），进程重启后仍可校准
CREATE TABLE IF NOT EXISTS budget_state(
  scan_id TEXT PRIMARY KEY,
  target_url TEXT NOT NULL DEFAULT '',
  started_wall REAL NOT NULL,
  rounds INTEGER NOT NULL DEFAULT 0,
  requests INTEGER NOT NULL DEFAULT 0,
  paused_at_wall REAL,
  paused_seconds REAL NOT NULL DEFAULT 0,
  approval_wait_seconds REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS candidates(
  id TEXT PRIMARY KEY,
  scan_id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  vuln_type TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  parameter TEXT NOT NULL,
  claim TEXT NOT NULL,
  detector TEXT NOT NULL,
  created_at TEXT NOT NULL,
  evidence_strength TEXT NOT NULL DEFAULT 'confirmed',  -- v1.1.3：confirmed / conditional
  matched_payload TEXT NOT NULL DEFAULT '',            -- v1.1.10：检测阶段命中的载荷
  object_ids TEXT NOT NULL DEFAULT '[]'                -- v1.1.10：IDOR 观察到的 200 对象编号（JSON 列表）
);
CREATE TABLE IF NOT EXISTS decisions(
  id TEXT PRIMARY KEY,
  candidate_id TEXT NOT NULL,
  function_name TEXT NOT NULL,
  reason TEXT NOT NULL,
  expected_result TEXT NOT NULL,
  decision_source TEXT NOT NULL,
  cache_hit INTEGER NOT NULL DEFAULT 0,
  risk_level TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS approvals(
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,                -- target / attack
  ref_id TEXT NOT NULL,
  action TEXT NOT NULL,              -- approve / reject
  actor TEXT NOT NULL,
  reason TEXT NOT NULL,
  created_at TEXT NOT NULL,
  batch_id TEXT NOT NULL DEFAULT ''  -- v1.1.8：批量授权所属批次（单条授权为空）
);
-- v1.1.8：第三方公开清单导入批次。40 条样本同属一个 origin，只能注册成
-- 一个目标，样本级信息（编号/参数名/是否需登录）落在这张表，扫描面由它决定。
CREATE TABLE IF NOT EXISTS catalog_imports(
  id TEXT PRIMARY KEY,                    -- 批次号（cbl_xxx）
  target_id TEXT NOT NULL,
  mode TEXT NOT NULL,                     -- practice / formal
  testbed_version TEXT NOT NULL,
  rules_version TEXT NOT NULL,
  sample_count INTEGER NOT NULL,
  samples TEXT NOT NULL,                  -- JSON: list[sample]
  accounts TEXT NOT NULL,                 -- JSON: list[{role,username,owns_resources}]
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
CREATE TABLE IF NOT EXISTS attack_runs(
  id TEXT PRIMARY KEY,
  decision_id TEXT NOT NULL UNIQUE,
  matched INTEGER NOT NULL,
  result_json TEXT NOT NULL,
  executed_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS conclusions(
  id TEXT PRIMARY KEY,
  candidate_id TEXT NOT NULL UNIQUE,
  state TEXT NOT NULL,
  evidence_level TEXT NOT NULL,
  decided_by TEXT NOT NULL,
  signature_note TEXT DEFAULT '',
  signed_by TEXT,
  signed_at TEXT,
  signature TEXT NOT NULL DEFAULT '',
  signature_key_id TEXT NOT NULL DEFAULT '',
  signed_payload_hash TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS evidence_index(
  id TEXT PRIMARY KEY,
  scan_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  hash TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  created_at TEXT NOT NULL,
  scan_seq INTEGER,
  encrypted INTEGER NOT NULL DEFAULT 0,
  signature TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS decision_cache(
  cache_key TEXT PRIMARY KEY,
  response_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  hits INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS truth_entries(
  id TEXT PRIMARY KEY,
  benchmark TEXT NOT NULL,
  vuln_type TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  parameter TEXT NOT NULL DEFAULT '',
  is_vulnerable INTEGER NOT NULL,    -- 0/1；列名不用 exists（SQL 关键字）
  notes TEXT NOT NULL DEFAULT '',
  UNIQUE(benchmark, vuln_type, endpoint, parameter)
);
CREATE TABLE IF NOT EXISTS evaluation_runs(
  id TEXT PRIMARY KEY,
  scan_id TEXT NOT NULL,
  benchmark TEXT NOT NULL,
  metrics_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS llm_config(
  id INTEGER PRIMARY KEY CHECK (id=1),
  enabled INTEGER NOT NULL DEFAULT 0,
  provider TEXT NOT NULL DEFAULT 'openai',
  base_url TEXT NOT NULL DEFAULT '',
  model TEXT NOT NULL DEFAULT '',
  api_key TEXT NOT NULL DEFAULT '',               -- 旧明文列（v1.1.4 起只写空串，迁移后不再使用）
  api_key_ciphertext TEXT NOT NULL DEFAULT '',    -- v1.1.4：AES-GCM 信封密文（JSON）
  updated_at TEXT,
  updated_by TEXT
);
-- v1.1.4 登录失败审计与防爆破：每次登录尝试（成功/失败）都记一行
CREATE TABLE IF NOT EXISTS login_attempts(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL,
  ip TEXT NOT NULL,
  success INTEGER NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_login_attempts_user_time
  ON login_attempts(username, created_at);
-- v1.0.1 的锚点表。v1.0.2 起锚点改为"证据目录之外的独立文件 + Ed25519 签名"
-- （见 webvuln/evidence/anchor.py），因为同库存储挡不住"能改链也能改这张表"的攻击者。
-- 表保留不删：删表是破坏性迁移，且旧库升级后仍可能需要读回历史锚点。
CREATE TABLE IF NOT EXISTS evidence_anchor(
  chain_path TEXT PRIMARY KEY,       -- 以链文件路径区分多套证据链
  head_hash TEXT NOT NULL,           -- 链头哈希
  record_count INTEGER NOT NULL,     -- 已确认写入的记录数
  updated_at TEXT NOT NULL
);
"""


class Database:
    """线程安全的 SQLite 门面：所有语句都在同一把可重入锁内执行。"""

    def __init__(self, path: str):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(
            path, check_same_thread=False, timeout=30.0,
            isolation_level=None,   # 自己管事务边界，避免隐式事务与 DDL 打架
        )
        self.conn.row_factory = sqlite3.Row
        with self._lock:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA busy_timeout=30000")
            self.conn.execute("PRAGMA synchronous=NORMAL")
            self.conn.executescript(SCHEMA)
            run_migrations(self.conn)

    def execute(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self.conn.execute(sql, params)
            return cur

    def executemany(self, sql: str, seq) -> sqlite3.Cursor:
        with self._lock:
            return self.conn.executemany(sql, seq)

    def query(self, sql: str, params: tuple = ()) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self.conn.execute(sql, params).fetchall()]

    def one(self, sql: str, params: tuple = ()) -> dict | None:
        with self._lock:
            row = self.conn.execute(sql, params).fetchone()
            return dict(row) if row else None

    def script(self, sql: str) -> None:
        with self._lock:
            self.conn.executescript(sql)

    def close(self) -> None:
        with self._lock:
            self.conn.close()
