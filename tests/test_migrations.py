"""SQLite 非破坏性迁移测试。

为什么必须测：v0.2.0 的库在升级到 1.0.0 时不能丢数据、不能要求重建。
迁移是"只有一次机会"的代码——线上跑错一次，证据就没了。
"""
from __future__ import annotations

import sqlite3

from webvuln.db.database import Database
from webvuln.db.migrations import SCHEMA_VERSION

# v0.2.0 的表结构（缺 signature 系列列、缺 cache_hit/scan_seq/encrypted、
# 缺 decision_cache / truth_entries / evaluation_runs 三张表）
LEGACY_SCHEMA = """
CREATE TABLE users(username TEXT PRIMARY KEY,password_hash TEXT NOT NULL,
  role TEXT NOT NULL,created_at TEXT NOT NULL);
CREATE TABLE targets(id TEXT PRIMARY KEY,url TEXT NOT NULL UNIQUE,scope TEXT NOT NULL,
  base_params TEXT NOT NULL DEFAULT '{}',justification TEXT DEFAULT '',
  status TEXT NOT NULL,submitted_by TEXT NOT NULL,submitted_at TEXT NOT NULL,
  approved_by TEXT,approved_at TEXT,expires_at TEXT,allow_private INTEGER DEFAULT 0);
CREATE TABLE scans(id TEXT PRIMARY KEY,target_id TEXT NOT NULL,status TEXT NOT NULL,
  started_by TEXT NOT NULL,started_at TEXT NOT NULL,finished_at TEXT);
CREATE TABLE candidates(id TEXT PRIMARY KEY,scan_id TEXT NOT NULL,target_id TEXT NOT NULL,
  vuln_type TEXT NOT NULL,endpoint TEXT NOT NULL,parameter TEXT NOT NULL,
  claim TEXT NOT NULL,detector TEXT NOT NULL,created_at TEXT NOT NULL);
CREATE TABLE decisions(id TEXT PRIMARY KEY,candidate_id TEXT NOT NULL,
  function_name TEXT NOT NULL,reason TEXT NOT NULL,expected_result TEXT NOT NULL,
  decision_source TEXT NOT NULL,risk_level TEXT NOT NULL,created_at TEXT NOT NULL);
CREATE TABLE approvals(id TEXT PRIMARY KEY,kind TEXT NOT NULL,ref_id TEXT NOT NULL,
  action TEXT NOT NULL,actor TEXT NOT NULL,reason TEXT NOT NULL,created_at TEXT NOT NULL);
CREATE TABLE attack_runs(id TEXT PRIMARY KEY,decision_id TEXT NOT NULL UNIQUE,
  matched INTEGER NOT NULL,result_json TEXT NOT NULL,executed_at TEXT NOT NULL);
CREATE TABLE conclusions(id TEXT PRIMARY KEY,candidate_id TEXT NOT NULL UNIQUE,
  state TEXT NOT NULL,evidence_level TEXT NOT NULL,decided_by TEXT NOT NULL,
  signature_note TEXT DEFAULT '',signed_by TEXT,signed_at TEXT,created_at TEXT NOT NULL);
CREATE TABLE evidence_index(id TEXT PRIMARY KEY,scan_id TEXT NOT NULL,kind TEXT NOT NULL,
  hash TEXT NOT NULL,prev_hash TEXT NOT NULL,created_at TEXT NOT NULL);
"""


def _make_legacy_db(path: str) -> None:
    conn = sqlite3.connect(path)
    conn.executescript(LEGACY_SCHEMA)
    conn.execute("INSERT INTO users VALUES('admin','hash','admin','2026-01-01')")
    conn.execute(
        "INSERT INTO scans VALUES('scan-old','tgt-old','finished','admin',"
        "'2026-01-01',NULL)"
    )
    conn.execute(
        "INSERT INTO conclusions VALUES('con-old','cand-old','CONFIRMED','Reproduced',"
        "'agent:rule','历史结论','sig-old','2026-01-02','2026-01-02')"
    )
    conn.execute(
        "INSERT INTO evidence_index VALUES('ev-old','scan-old','scan_start',"
        "'abc','GENESIS','2026-01-01')"
    )
    conn.commit()
    conn.close()


def _columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}


def test_legacy_database_is_upgraded_without_data_loss(tmp_path):
    path = str(tmp_path / "legacy.db")
    _make_legacy_db(path)

    Database(path)   # 打开即迁移

    conn = sqlite3.connect(path)
    try:
        # 旧数据一条不少
        assert conn.execute("SELECT COUNT(*) FROM conclusions").fetchone()[0] == 1
        # 旧数据（签署人/时间）必须原样保留
        assert conn.execute(
            "SELECT signed_by FROM conclusions WHERE id='con-old'"
        ).fetchone()[0] == "sig-old"
        # 新列以默认值补齐，不会把旧记录变成"已签名"
        assert conn.execute(
            "SELECT signature FROM conclusions WHERE id='con-old'"
        ).fetchone()[0] == ""

        # 新列已补齐且带默认值
        conclusion_cols = _columns(conn, "conclusions")
        assert {"signature", "signature_key_id", "signed_payload_hash"} <= conclusion_cols
        assert {"cache_hit"} <= _columns(conn, "decisions")
        assert {"scan_seq", "encrypted", "signature"} <= _columns(conn, "evidence_index")

        # 新表已建好，且真值表的列名不是 SQL 关键字
        tables = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"decision_cache", "truth_entries", "evaluation_runs"} <= tables
        assert "is_vulnerable" in _columns(conn, "truth_entries")
        assert "evidence_anchor" in tables   # v2 新增

        assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    finally:
        conn.close()


def test_migration_is_idempotent(tmp_path):
    path = str(tmp_path / "fresh.db")
    Database(path)
    Database(path)   # 第二次打开不应报错、不应重复加列
    conn = sqlite3.connect(path)
    try:
        # 读常量而不是写死数字：写死会让每次加迁移都误报（v1.0.0 踩过一次）
        assert conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    finally:
        conn.close()
