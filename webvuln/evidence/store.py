"""证据存储实现：append-only 文件链 + SQLite 索引。

职责边界（不可违反）：
- 本模块只负责"写一条记录、读回记录、校验哈希链"，不解释业务语义；
- 记录一旦落盘不得修改，任何篡改都必须让 `verify()` / `verify_scan()` 失败；
- 载荷加密与结论签名通过注入的契约完成（`EvidenceProtector` / `ConclusionSigner`），
  本模块不直接依赖 cryptography，也不持有密钥。

哈希口径：`hash = sha256(prev_hash + "|" + canonical(body))`，其中 `body` 排除了
空的可选字段（`EMPTY_FIELDS`）。排除空字段是为了让 v0.2.0 之前写入的旧链在升级后
仍能校验通过，不会因为新增字段被误判为"篡改"。

并发与截断（v1.0.1）：
- `append()` 是"读链头 → 算哈希 → 追加 → 更新索引 → 更新锚点"的复合操作，
  必须整体持锁；否则两条线程会拿到同一 `prev_hash`，链直接分叉（实测 6 线程
  120 条只写入 29 条且 `verify()` 变 False）。
- 哈希链天然无法发现"尾部整段删除"：删掉最后 N 条后剩下的仍是自洽合法链。
  因此每次 append 把 `(head_hash, record_count)` 记进锚点，
  `verify()` 末尾与锚点比对——记录数变少或同长度但链头不同即判失败。

锚点外置与签名（v1.0.2）：
- 锚点从 `evidence_anchor` 表迁到证据目录**之外**的独立文件（`evidence.anchor.json`）。
  同库存储的问题是：能改链的人通常也能改那张表，两边一致就骗过 `verify()`。
- 锚点用 Ed25519 签名，伪造需要私钥。详见 `webvuln/evidence/anchor.py`。
"""
from __future__ import annotations

import hashlib
import json
import threading
from pathlib import Path
from typing import Any, Optional

from webvuln.contracts.evidence import EvidenceStore
from webvuln.contracts.protection import EvidenceProtectionError, EvidenceProtector
from webvuln.contracts.signing import ConclusionSigner, build_conclusion_payload
from webvuln.db.database import Database
from webvuln.evidence.anchor import AnchorStore, default_anchor_path
from webvuln.models.schemas import EvidenceRecord, now_iso, uid

GENESIS = "GENESIS"
DEFAULT_APP_VERSION = "1.0.2"

# 空值即"旧记录没有这个字段"，不计入哈希，保证旧链升级后仍可校验。
EMPTY_FIELDS = (
    "app_version",
    "payload_ciphertext",
    "payload_nonce",
    "wrapped_key",
    "wrapped_key_nonce",
    "encryption_key_id",
)


def canonical(obj: Any) -> str:
    """稳定序列化：键排序 + 无多余空白，保证跨进程/跨平台哈希一致。"""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def compute_hash(prev_hash: str, record_body: dict) -> str:
    return hashlib.sha256((prev_hash + "|" + canonical(record_body)).encode()).hexdigest()


def body(record: EvidenceRecord) -> dict:
    """参与哈希计算的记录正文（去掉 hash 自身与空的可选字段）。"""
    data = record.model_dump(exclude={"hash"})
    if record.payload_ciphertext:
        # 加密记录只对密文与元数据入链，明文不落盘也不入链
        data["payload"] = {}
    for field in EMPTY_FIELDS:
        if not data.get(field):
            data.pop(field, None)
    return data


class FileEvidenceStore(EvidenceStore):
    """文件链（chain.jsonl）为主存，SQLite `evidence_index` 为可查询索引。"""

    def __init__(
        self,
        root: str | Path,
        db: Database,
        app_version: str = DEFAULT_APP_VERSION,
        protector: Optional[EvidenceProtector] = None,
        signer: Optional[ConclusionSigner] = None,
        anchor_path: str | Path | None = None,
    ):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.chain_path = self.root / "chain.jsonl"
        self.db = db
        self.app_version = app_version
        self.protector = protector
        self.signer = signer
        self._lock = threading.RLock()
        self._last_hash = self._read_head()
        self._count = self._count_records()
        self._fingerprint = self._current_fingerprint()
        self._anchor_key = str(self.chain_path.resolve())
        # 锚点默认落在证据目录的同级，改链的人需要额外权限才能一并改它
        self.anchors = AnchorStore(
            anchor_path or default_anchor_path(self.root), signer=signer
        )

    # ---- 文件指纹：判断外部是否改动过链文件（增量校验的前提） ----
    def _current_fingerprint(self):
        try:
            stat = self.chain_path.stat()
            return (stat.st_mtime_ns, stat.st_size)
        except FileNotFoundError:
            return None

    def _touch(self) -> None:
        self._fingerprint = self._current_fingerprint()

    def _read_head(self) -> str:
        if not self.chain_path.exists():
            return GENESIS
        last = GENESIS
        with open(self.chain_path, encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    last = json.loads(line)["hash"]
        return last

    # ---- 写入 ----
    def append(self, scan_id: str, kind: str, payload: dict) -> EvidenceRecord:
        with self._lock:
            return self._append_locked(scan_id, kind, payload)

    def _append_locked(self, scan_id: str, kind: str, payload: dict) -> EvidenceRecord:
        envelope = (
            self.protector.encrypt_payload(payload)
            if self.protector is not None and self.protector.enabled
            else {}
        )
        seq = self.db.one(
            "SELECT COALESCE(MAX(scan_seq),0)+1 AS seq FROM evidence_index WHERE scan_id=?",
            (scan_id,),
        )["seq"]
        record = EvidenceRecord(
            id=uid("ev"),
            scan_id=scan_id,
            kind=kind,
            payload={} if envelope else payload,
            prev_hash=self._last_hash,
            created_at=now_iso(),
            app_version=self.app_version,
            **envelope,
        )
        record.hash = compute_hash(record.prev_hash, body(record))
        with open(self.chain_path, "a", encoding="utf-8") as handle:
            handle.write(canonical({**body(record), "hash": record.hash}) + "\n")
        self._last_hash = record.hash
        self._count += 1
        self.db.execute(
            "INSERT INTO evidence_index(id,scan_id,kind,hash,prev_hash,created_at,"
            "scan_seq,encrypted,signature) VALUES(?,?,?,?,?,?,?,?,?)",
            (record.id, scan_id, kind, record.hash, record.prev_hash,
             record.created_at, seq, int(bool(envelope)), ""),
        )
        self._write_anchor(record.hash, self._count)
        self._touch()
        # 返回给调用方的是"带明文"的副本：明文只在内存里，不落盘
        return EvidenceRecord(
            id=record.id, scan_id=scan_id, kind=kind, payload=payload,
            prev_hash=record.prev_hash, hash=record.hash,
            created_at=record.created_at, app_version=self.app_version, **envelope,
        )

    # ---- 锚点：让"删掉尾部"可被发现 ----
    def _count_records(self) -> int:
        try:
            with open(self.chain_path, encoding="utf-8") as handle:
                return sum(1 for line in handle if line.strip())
        except FileNotFoundError:
            return 0

    def _write_anchor(self, head_hash: str, count: int) -> None:
        """写到证据目录之外的独立文件（v1.0.2 起；原来是同库的 evidence_anchor 表）。"""
        self.anchors.write(self._anchor_key, head_hash, count)

    def anchor(self) -> dict | None:
        return self.anchors.read()

    def _anchor_ok(self, head_hash: str, count: int) -> tuple[bool, str]:
        """锚点一致性 + 锚点自身签名，一起判。返回 (是否通过, 原因)。"""
        return self.anchors.check(head_hash, count)

    # ---- 读取 ----
    def _iter_records(self, decrypt: bool = True) -> list[EvidenceRecord]:
        """按写入顺序读回全部记录；`decrypt=False` 用于校验场景（只看密文与哈希）。"""
        records: list[EvidenceRecord] = []
        if not self.chain_path.exists():
            return records
        with open(self.chain_path, encoding="utf-8") as handle:
            for line in handle:
                if not line.strip():
                    continue
                record = EvidenceRecord(**json.loads(line))
                if decrypt and record.payload_ciphertext:
                    if self.protector is None:
                        raise EvidenceProtectionError("证据已加密但保护器未配置")
                    record.payload = self.protector.decrypt_payload(
                        payload_ciphertext=record.payload_ciphertext,
                        payload_nonce=record.payload_nonce,
                        wrapped_key=record.wrapped_key,
                        wrapped_key_nonce=record.wrapped_key_nonce,
                        encryption_key_id=record.encryption_key_id,
                    )
                records.append(record)
        return records

    # 兼容旧调用名（v0.2.0 内部使用 `_iter`）
    def _iter(self, decrypt: bool = True) -> list[EvidenceRecord]:
        return self._iter_records(decrypt)

    def get(self, evidence_id: str) -> EvidenceRecord | None:
        return next((r for r in self._iter_records(True) if r.id == evidence_id), None)

    def for_scan(self, scan_id: str) -> list[EvidenceRecord]:
        return [r for r in self._iter_records(True) if r.scan_id == scan_id]

    # ---- 导出（v1.1.11 / CR-02）：单次扫描的原始记录行 ----
    def export_raw_lines(self, scan_id: str) -> list[str]:
        """按链顺序返回某次扫描的原始 JSON 行（不解密、不改写、不落明文）。

        证据包导出用它：records.jsonl 与磁盘上的链逐字节同形，密文记录保持密文。
        """
        lines: list[str] = []
        if not self.chain_path.exists():
            return lines
        with self._lock, open(self.chain_path, encoding="utf-8") as handle:
            for line in handle:
                stripped = line.strip()
                if stripped and json.loads(stripped).get("scan_id") == scan_id:
                    lines.append(stripped)
        return lines

    # ---- 校验 ----
    def verify(self) -> bool:
        """重放全链：前驱哈希必须等于上一条的哈希，重算哈希一致，且与锚点吻合。

        锚点比对是 v1.0.1 新增的：没有它，删掉链尾若干条后剩余部分依然自洽，
        `verify()` 会误判为通过（实测 10 条删到 6 条仍返回 True）。
        v1.0.2 起锚点在证据目录之外并签名，能同时改链与锚点的人还需要私钥。
        """
        return self.verify_report()["verified"]

    def verify_report(self) -> dict:
        """`verify()` 的可解释版本：告诉评审方**为什么**不通过。"""
        with self._lock:
            verified, reason = self._verify_chain()
            return {
                "verified": verified,
                "reason": reason,
                "head_hash": self._last_hash,
                "record_count": self._count,
                "anchor_path": str(self.anchors.path),
                "anchor_signed": bool(
                    (self.anchors.read() or {}).get("signature")
                ),
            }

    def _verify_chain(self) -> tuple[bool, str]:
        try:
            prev = GENESIS
            count = 0
            for record in self._iter_records(False):
                if record.prev_hash != prev:
                    return False, f"第 {count + 1} 条记录的前驱哈希不匹配（链被插入或重排）"
                if compute_hash(prev, body(record)) != record.hash:
                    return False, f"第 {count + 1} 条记录的重算哈希不一致（内容被改）"
                prev = record.hash
                count += 1

            anchor_ok, anchor_reason = self._anchor_ok(prev, count)
            if not anchor_ok:
                return False, anchor_reason

            self._last_hash = prev
            self._count = count
            self._touch()
            return True, anchor_reason
        except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
            # 链文件损坏同样视为"未通过校验"，而不是让调用方崩掉
            return False, f"链文件损坏或不可读：{type(exc).__name__}"

    def verify_scan(self, scan_id: str) -> bool:
        """校验单次扫描子链：首条前驱全局可达 + 各条按全局链顺序单调递增。

        只做 O(n) 遍历（v0.2.0 之前是 O(n²) 的全表比对，大链下会超时）。

        全局 `chain.jsonl` 是唯一真身，不同 scan_id 的记录（以及跨轮交接的
        `handoff-backlog` 记录）本就会交错追加，因此不能要求"按 scan_id 过滤
        后相邻两行的 prev_hash 直接相等"——审批人离线时先写入 handoff 记录、
        审批人上线后继续往同一扫描追加记录，必然出现交错。这里改为逐条核对
        它在全局链中的位置与 prev_hash，既允许交错，又能发现索引篡改或链改动。
        """
        if self._current_fingerprint() != self._fingerprint and not self.verify():
            return False
        chain_hashes: list[str] = []
        prev_of: dict[str, str] = {}
        if self.chain_path.exists():
            with self._lock, open(self.chain_path, encoding="utf-8") as handle:
                for line in handle:
                    if not line.strip():
                        continue
                    rec = json.loads(line)
                    h = rec.get("hash", "")
                    chain_hashes.append(h)
                    prev_of[h] = rec.get("prev_hash", "")
        position = {h: i for i, h in enumerate(chain_hashes)}
        rows = self.db.query(
            "SELECT id,hash,prev_hash FROM evidence_index WHERE scan_id=?"
            " ORDER BY COALESCE(scan_seq,9223372036854775807),created_at,id",
            (scan_id,),
        )
        if not rows:
            return False
        first_prev = rows[0]["prev_hash"]
        if first_prev != GENESIS and first_prev not in position:
            return False
        last_pos = -1
        for row in rows:
            h = row["hash"]
            pos = position.get(h)
            if pos is None or pos <= last_pos or prev_of.get(h) != row["prev_hash"]:
                return False
            last_pos = pos
        return True

    # ---- manifest：评价方的审查入口（计划书第 10 章） ----
    def _verify_signature(self, row: dict) -> bool:
        if not (self.signer and self.signer.can_verify and row.get("signature")):
            return False
        payload = build_conclusion_payload(
            row,
            row.get("signed_by") or "",
            row.get("signature_note") or "",
            row.get("signed_at") or "",
        )
        return bool(self.signer.verify_payload(
            payload, row["signature"], row.get("signed_payload_hash", "")
        ))

    def manifest(self) -> dict:
        try:
            records = self._iter_records(True)
            decrypt_error = ""
        except EvidenceProtectionError as exc:
            records = self._iter_records(False)
            decrypt_error = str(exc)

        conclusions_by_candidate: dict[str, list[dict]] = {}
        for row in self.db.query(
            "SELECT id,candidate_id,state,evidence_level,decided_by,signed_by,signed_at,"
            "signature_note,signature,signature_key_id,signed_payload_hash FROM conclusions"
        ):
            conclusions_by_candidate.setdefault(row["candidate_id"], []).append(row)

        entries: list[dict] = []
        signatures: dict[str, dict] = {}
        for record in records:
            payload = record.payload or {}
            linked: list[dict] = []
            conclusion_ids: list[str] = []
            if payload.get("candidate_id"):
                linked += conclusions_by_candidate.get(payload["candidate_id"], [])
                conclusion_ids += [row["id"] for row in linked]
            if payload.get("conclusion_id"):
                conclusion_ids.append(payload["conclusion_id"])
                linked += [
                    row for row in conclusions_by_candidate.get(payload.get("candidate_id"), [])
                    if row["id"] == payload["conclusion_id"]
                ]

            signature = None
            signature_valid = None
            for row in linked:
                if row.get("signature"):
                    signature = row["signature"]
                    signature_valid = self._verify_signature(row)
                    signatures[row["id"]] = {
                        "conclusion_id": row["id"],
                        "signature": signature,
                        "key_id": row["signature_key_id"],
                        "valid": signature_valid,
                    }
                    break

            entries.append({
                "id": record.id,
                "kind": record.kind,
                "scan_id": record.scan_id,
                "hash": record.hash,
                "prev_hash": record.prev_hash,
                "created_at": record.created_at,
                "app_version": record.app_version,
                "encrypted": bool(record.payload_ciphertext),
                "conclusion_ids": conclusion_ids,
                "signature": signature,
                "signature_valid": signature_valid,
            })

        report = self.verify_report()
        verified = report["verified"]
        signatures_valid = all(s["valid"] for s in signatures.values()) if signatures else True
        return {
            "app_version": self.app_version,
            "head_hash": self._last_hash,
            "record_count": len(records),
            "verified": verified,
            "anchor": {
                "path": report["anchor_path"],
                "signed": report["anchor_signed"],
                "record_count": report["record_count"],
                "reason": report["reason"],
                # 锚点在证据目录之外：能改链的人要一并改它，还需要签名私钥
                "outside_evidence_dir": True,
            },
            "protection": {
                "encryption_enabled": bool(self.protector and self.protector.enabled),
                "encrypted_records": sum(1 for r in records if r.payload_ciphertext),
                "decrypt_error": decrypt_error,
                "signing_enabled": bool(self.signer and self.signer.can_sign),
                "signature_verification_enabled": bool(self.signer and self.signer.can_verify),
            },
            "signatures": list(signatures.values()),
            "signatures_valid": signatures_valid and verified,
            "records": entries,
        }
