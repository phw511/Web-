"""证据链锚点回归：哈希链本身发现不了"尾部被整段删除"。

删掉最后 N 条之后，剩下的部分依然是一条自洽的合法链——每条记录的 prev_hash
都对得上，重算哈希也一致。v1.0.0 实测把 10 条删到 6 条，`verify()` 仍返回 True。

v1.0.1 每次 append 把 `(head_hash, record_count)` 写进 `evidence_anchor`，
校验时比对，从而发现截断与同长度替换。
"""
from __future__ import annotations

from webvuln.db.database import Database
from webvuln.evidence.store import FileEvidenceStore


def _store(tmp_path, name="ev"):
    db = Database(str(tmp_path / "app.db"))
    return db, FileEvidenceStore(str(tmp_path / name), db, app_version="1.0.1")


def test_anchor_is_written_on_append(tmp_path):
    _db, store = _store(tmp_path)
    for i in range(3):
        store.append("scan", "probe", {"i": i})

    anchor = store.anchor()
    assert anchor is not None
    assert anchor["record_count"] == 3
    assert anchor["head_hash"] == store._last_hash


def test_truncation_is_detected(tmp_path):
    _db, store = _store(tmp_path)
    for i in range(10):
        store.append("scan", "probe", {"i": i})
    assert store.verify() is True

    lines = store.chain_path.read_text(encoding="utf-8").splitlines()
    store.chain_path.write_text("\n".join(lines[:6]) + "\n", encoding="utf-8")

    reopened = FileEvidenceStore(str(tmp_path / "ev"), _db, app_version="1.0.1")
    assert len(reopened._iter_records(False)) == 6
    assert reopened.verify() is False, "尾部截断未被发现——锚点没生效"


def test_append_after_verify_keeps_anchor_in_sync(tmp_path):
    """verify() 会重算链头与记录数，之后继续 append 不应误判为异常。"""
    _db, store = _store(tmp_path)
    for i in range(4):
        store.append("scan", "probe", {"i": i})
    assert store.verify() is True
    store.append("scan", "probe", {"i": 99})

    assert store.anchor()["record_count"] == 5
    assert store.verify() is True


def test_independent_chains_have_independent_anchors(tmp_path):
    """同一个库下挂两条不同目录的链，锚点不能互相覆盖。"""
    db = Database(str(tmp_path / "app.db"))
    a = FileEvidenceStore(str(tmp_path / "ev-a"), db, app_version="1.0.1")
    b = FileEvidenceStore(str(tmp_path / "ev-b"), db, app_version="1.0.1")

    a.append("s", "probe", {"n": 1})
    b.append("s", "probe", {"n": 1})
    b.append("s", "probe", {"n": 2})

    assert a.anchor()["record_count"] == 1
    assert b.anchor()["record_count"] == 2
    assert a.verify() is True and b.verify() is True
