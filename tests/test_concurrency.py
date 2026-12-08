"""并发安全回归：v1.0.0 在多线程下会丢数据、并把证据链写断。

为什么必须测：这两条是"证据不可篡改"和"扫描结果可信"的地基。
v1.0.0 的 `Database` 用 `check_same_thread=False` 共享单个 sqlite3 连接却不加锁，
实测 8 线程 480 条只落库 84 条；证据链 6 线程 120 条只写入 29 条，
并且 `verify()` 直接变成 False —— 正常使用后系统会自己"证明"证据被篡改过。

这类缺陷不会在单线程测试里出现，所以必须显式造并发。
"""
from __future__ import annotations

import threading

from webvuln.db.database import Database
from webvuln.evidence.store import FileEvidenceStore

THREADS = 6
PER_THREAD = 20


def _run(target, n_threads=THREADS, per_thread=PER_THREAD):
    errors: list[str] = []

    def worker(idx: int):
        try:
            for j in range(per_thread):
                target(idx, j)
        except Exception as exc:                      # noqa: BLE001 - 要收集任何异常
            errors.append(f"{type(exc).__name__}: {exc}")

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return errors


def test_concurrent_writes_do_not_lose_rows(tmp_path):
    db = Database(str(tmp_path / "conc.db"))

    def write(i, j):
        db.execute(
            "INSERT INTO evidence_index(id,scan_id,kind,hash,prev_hash,created_at,"
            "scan_seq,encrypted,signature) VALUES(?,?,?,?,?,?,?,?,?)",
            (f"e{i}-{j}", "s", "k", "h", "p", "2026-01-01", j, 0, ""),
        )

    errors = _run(write)
    total = db.one("SELECT COUNT(*) AS c FROM evidence_index")["c"]

    assert errors == [], f"并发写入抛异常：{errors}"
    assert total == THREADS * PER_THREAD, f"丢写：期望 {THREADS*PER_THREAD} 条，实际 {total} 条"


def test_concurrent_evidence_append_keeps_chain_valid(tmp_path):
    db = Database(str(tmp_path / "conc.db"))
    store = FileEvidenceStore(str(tmp_path / "ev"), db, app_version="1.0.1")

    def append(i, j):
        store.append(f"scan-{i}", "probe", {"i": i, "j": j})

    errors = _run(append)

    assert errors == [], f"并发追加抛异常：{errors}"
    records = store._iter_records(False)
    assert len(records) == THREADS * PER_THREAD, f"丢写：期望 {THREADS*PER_THREAD} 条，实际 {len(records)}"
    # 关键断言：并发之后哈希链仍然自洽。v1.0.0 在这里是 False。
    assert store.verify() is True, "并发写入后哈希链断裂——说明 prev_hash 读改写不是原子的"


def test_concurrent_writes_are_all_queryable(tmp_path):
    """并发写入的内容要能被完整读回，而不只是计数对得上。"""
    db = Database(str(tmp_path / "conc.db"))

    def write(i, j):
        db.execute(
            "INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)",
            (f"u{i}-{j}", "h", "viewer", "2026-01-01"),
        )

    _run(write)
    rows = db.query("SELECT username FROM users")
    assert len(rows) == THREADS * PER_THREAD
    assert len({r["username"] for r in rows}) == THREADS * PER_THREAD
